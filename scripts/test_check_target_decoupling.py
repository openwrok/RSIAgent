"""Tests for the target rebuild check (plan2:H2-14), with a stand-in for cargo."""
import contextlib
import io
import os
import resource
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
import json, os, subprocess, sys, time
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
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    ready = Path(os.environ["FAKE_CARGO_LOG"] + ".ready")
    ready.with_suffix(".tmp").write_text(f"{os.getpid()} {child.pid}")
    ready.with_suffix(".tmp").rename(ready)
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
done_() {{ echo "test result: $1. $2 passed; $3 failed; 0 ignored; 0 measured; 0 filtered out"; }}
fail() {{ echo "$1"; done_ FAILED 0 1; exit 101; }}
case "$2" in
  *contract_source_pins*) [ {int(pin_changed)} = 0 ] || fail contract_sources_are_frozen_per_version ;;
  *) case "$RSIA_TARGET_DECOUPLING_PHASE" in
       verify) [ {int(target_changed and mode != "old-control-accepted")} = 0 ] || fail 'unregistered config projection contract'
               [ {int(hosts_broken)} = 0 ] || fail 'control refused' ;;
       refused) [ {int(altered)} = 1 ] || fail unwrap_err ;;
     esac ;;
esac
done_ ok 1 0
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

    def test_an_old_control_accepted_by_a_changed_target_is_a_mismatch(self):
        status, lines = self.run_check("--only", "pin-target", mode="old-control-accepted")
        self.assertEqual(status, 1)
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("CHECK FAILED: pin-target:"), lines[0])
        self.assertIn("the old control is refused", lines[0])

    def stand_in(self, output, status=0, shell=""):
        """A Check and a test binary that prints `output` and exits with `status`."""
        work = Path(tempfile.mkdtemp(dir=self.root))
        work.chmod(0o755)
        runner = check.Check(self.repo, "HEAD", work, work / "target")
        (runner.source / "crates/evo-engine").mkdir(parents=True)
        binary = work / "stand-in"
        binary.write_text(f"#!/bin/sh\n{shell}\ncat <<'END'\n{output}\nEND\nexit {status}\n")
        binary.chmod(0o755)
        return runner, binary

    @staticmethod
    def summary(passed, failed=0, ignored=0, verdict=None):
        verdict = verdict or ("FAILED" if failed else "ok")
        return (
            f"test result: {verdict}. {passed} passed; {failed} failed; {ignored} ignored; "
            "0 measured; 7 filtered out; finished in 0.00s"
        )

    def test_exactly_one_test_has_to_run(self):
        head = "running 1 test\n"
        passed = self.stand_in(head + self.summary(1))
        passed[0].expect_pass(passed[1], "name")
        failed = self.stand_in(head + "why\n" + self.summary(0, 1), 101)
        failed[0].expect_failure("why", failed[1], "name")
        # A summary quoted by the test itself comes before the real one.
        quoted = self.stand_in(f"{head}{self.summary(0, 1)}\n{self.summary(1)}")
        quoted[0].expect_pass(quoted[1], "name")
        refused = {
            "ignored": (head + self.summary(0, ignored=1), 0),
            "none": ("running 0 tests\n" + self.summary(0), 0),
            "two": ("running 2 tests\n" + self.summary(2), 0),
            "eleven": (head + self.summary(11), 0),
            "one of two failed": (head + self.summary(1, 1), 101),
            "no summary": (head + "why", 0),
            "crashed": (head + "why", 134),
            "quoted only": (head + "  " + self.summary(1), 0),
            "passed but exit status": (head + "why\n" + self.summary(1), 101),
            "failed but no exit status": (head + "why\n" + self.summary(0, 1), 0),
        }
        for label, (output, status) in refused.items():
            runner, binary = self.stand_in(output, status)
            for expect in (runner.expect_pass, lambda *a: runner.expect_failure("why", *a)):
                with self.subTest(label), self.assertRaises(check.Broken):
                    expect(binary, "name")

    def test_an_expected_failure_has_to_give_the_reason(self):
        runner, binary = self.stand_in("another reason\n" + self.summary(0, 1), 101)
        with self.assertRaises(check.Mismatch):
            runner.expect_failure("why", binary, "name")
        with self.assertRaises(check.Mismatch):
            runner.expect_pass(binary, "name")
        runner, binary = self.stand_in("why\n" + self.summary(1))
        with self.assertRaises(check.Mismatch):
            runner.expect_failure("why", binary, "name")

    def test_no_rsia_variable_of_the_caller_reaches_a_test(self):
        runner, binary = self.stand_in(self.summary(1), shell="env | grep '^RSIA_' | sort")
        with mock.patch.dict(os.environ, {"RSIA_LEFTOVER": "1", "RSIA_TARGET_DECOUPLING_PHASE": "x"}):
            self.assertNotIn("RSIA_", runner.run_test(binary, "name")[1])
            output = runner.run_test(binary, "name", "/d", "write")[1]
        self.assertEqual(
            output.splitlines()[:-1],
            ["RSIA_TARGET_DECOUPLING_DIR=/d", "RSIA_TARGET_DECOUPLING_PHASE=write"],
        )

    def test_exported_files_are_newer_than_an_earlier_build(self):
        with mock.patch.dict(os.environ, {"GIT_COMMITTER_DATE": "2001-01-01T00:00:00Z"}):
            self.commit({"old": "old\n"})
        work = self.root / "work"
        work.mkdir()
        runner = check.Check(self.repo, "HEAD", work, work / "target")
        earliest = time.time() - 60
        runner.export()
        files = [path for path in runner.source.rglob("*") if path.is_file()]
        self.assertTrue(files)
        for path in files:
            self.assertGreater(path.stat().st_mtime, earliest, path)

    def wait_until(self, condition, what):
        deadline = time.monotonic() + 20
        while not condition():
            self.assertLess(time.monotonic(), deadline, f"timed out waiting for {what}")
            time.sleep(0.02)

    @staticmethod
    def running(pid):
        # An orphan that nothing has reaped yet is dead too.
        state = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], stdout=subprocess.PIPE, text=True)
        return state.stdout.strip()[:1] not in ("", "Z")

    def start_sleeping_check(self, hangup=signal.SIG_DFL):
        """Runs the script until cargo and a child of cargo are asleep."""

        def dispositions():
            signal.signal(signal.SIGHUP, hangup)
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        ready = Path(f"{self.log}.ready")
        ready.unlink(missing_ok=True)
        process = subprocess.Popen(
            [sys.executable, "-B", check.__file__, str(self.repo)],
            env={**os.environ, "FAKE_CARGO": "sleep", "TMPDIR": str(self.scratch)},
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=dispositions,
        )
        pids = []

        def stop():
            if process.poll() is None:
                process.kill()
            # cargo leads the group its own child is in.
            if pids and any(map(self.running, pids)):
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(pids[0], signal.SIGKILL)
            process.communicate()

        self.addCleanup(stop)
        self.wait_until(lambda: ready.exists() or process.poll() is not None, "cargo")
        pids.extend(map(int, ready.read_text().split()))
        self.assertTrue(all(map(self.running, pids)))
        return process, pids

    def assert_stopped_by(self, number, process, pids):
        out, _ = process.communicate(timeout=20)
        self.assertEqual(process.returncode, 2, out)
        self.assertIn(f"received {number.name}", out)
        self.assertEqual(list(self.scratch.iterdir()), [])
        self.wait_until(lambda: not any(map(self.running, pids)), "cargo and its child to die")

    def test_a_signal_leaves_nothing_behind(self):
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
            with self.subTest(number.name):
                process, pids = self.start_sleeping_check()
                process.send_signal(number)
                self.assert_stopped_by(number, process, pids)

    def test_an_ignored_hangup_stays_ignored(self):
        process, pids = self.start_sleeping_check(hangup=signal.SIG_IGN)
        process.send_signal(signal.SIGHUP)
        # Were SIGHUP caught, it would be handled first and named in the result.
        process.send_signal(signal.SIGTERM)
        self.assert_stopped_by(signal.SIGTERM, process, pids)

    def test_a_signal_during_the_cleanup_does_not_cut_it_short(self):
        cleanup = tempfile.TemporaryDirectory.cleanup
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT):
            # Never let a signal reach the test runner with its default action.
            previous = signal.signal(number, lambda *_: self.fail(f"{number.name} was not handled"))
            self.addCleanup(signal.signal, number, previous)

            def interrupted_cleanup(directory, number=number):
                if Path(directory.name).name.startswith("target-decoupling-"):
                    signal.raise_signal(number)
                cleanup(directory)

            with (
                self.subTest(number.name),
                mock.patch.object(tempfile.TemporaryDirectory, "cleanup", interrupted_cleanup),
            ):
                self.assertEqual(self.run_check("--only", "build"), (0, ["ok: build"]))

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
