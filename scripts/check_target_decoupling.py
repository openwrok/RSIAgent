#!/usr/bin/env python3
"""Rebuild check for the config-precedence target digest (plan2:H2-14, plan2:D-97).

It builds the config-precedence tests from a committed revision, changes sources
in a disposable export of it, rebuilds, and verifies what the first build wrote.
The caller's checkout, index and refs are only read.

Needs Python 3.12, about 15 minutes and 3 to 5 GB of disk. Run it when one of
TRIGGER_PATHS changes (listed by --help). It does not use the network: fetch the
dependencies first (`cargo fetch --locked`) and install the pinned toolchain.
Run as root, the test binaries are started as nobody (the owned workspace
refuses uid 0), so TMPDIR must be reachable by nobody.

Standard output holds one result line for each case. Exit status: 0 all cases
hold; 1 a check did not hold; 2 the build or the environment failed, which stops
the run and takes precedence.
"""
import argparse
import io
import json
import os
import pwd
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROUND_TRIP = "registered_control_and_report_hold_when_reopened"
INTEGRATION = "config_precedence_development_v45"
PIN = "development::projection::contract_source_pins::contract_sources_are_frozen_per_version"
PROBE = "target-decoupling-probe"

HOSTS = "crates/evo-engine/src/hosts.rs"
STORAGE = "crates/evo-storage/src/lib.rs"
TARGET = "crates/evo-engine/src/config_precedence_target.rs"
GENERATOR = "crates/evo-core/src/evaluation/config_precedence_generator.rs"
ORACLE = "crates/evo-core/src/evaluation/config_precedence_oracle.rs"

TRIGGER_PATHS = (
    TARGET,
    GENERATOR,
    ORACLE,
    "crates/evo-engine/src/development.rs",
    "crates/evo-engine/src/development_projection.rs",
    HOSTS,
    STORAGE,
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
)

SNAPSHOT_ANCHOR = "            Ok(OwnedConfigSnapshot {\n                selector: self.case.selector(),"
SNAPSHOT_CHANGES = {
    "snapshot-extra": """            let extra = SnapshotFile {
                logical_id: "extra",
                source_path: "extra",
                format: files[0].format,
                bytes: files[0].bytes.clone(),
            };
            files.push(extra);
""",
    "snapshot-reorder": "            files.reverse();\n",
}
PINNED = {"pin-target": TARGET, "pin-generator": GENERATOR, "pin-oracle": ORACLE}
CASES = ["build", "hosts", "storage", "member", *SNAPSHOT_CHANGES, *PINNED]
SIGNALS = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP, signal.SIGQUIT)
# libtest's closing line: passed, failed, ignored.
SUMMARY = re.compile(r"^test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored;", re.M)


class Mismatch(Exception):
    """The code under check did not behave as required."""


class Broken(Exception):
    """The check could not be carried out."""


class Interrupted(BaseException):
    pass


def run(command, **kwargs):
    """subprocess.run that takes the whole process group down when interrupted."""
    with subprocess.Popen(command, start_new_session=True, **kwargs) as process:
        try:
            output, _ = process.communicate()
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            raise
    return subprocess.CompletedProcess(command, process.returncode, output)


def git(repo, *args):
    done = run(["git", "-C", str(repo), *args], stdout=subprocess.PIPE)
    if done.returncode:
        raise Broken(f"git {args[0]} exited {done.returncode}")
    return done.stdout


class Check:
    def __init__(self, repo, rev, work, target_dir):
        self.repo, self.rev, self.work, self.target = repo, rev, work, target_dir
        self.source = work / "source"
        self.step = "setup"
        self.as_nobody = {}
        if os.geteuid() == 0:
            nobody = pwd.getpwnam("nobody")
            self.as_nobody = {"user": nobody.pw_uid, "group": nobody.pw_gid, "extra_groups": []}
        self.scratch = self.data_dir("tmp")

    def note(self, step):
        self.step = step
        print(f"== {step}", file=sys.stderr, flush=True)

    def export(self):
        """A fresh copy of the revision, newer than anything already built."""
        shutil.rmtree(self.source, ignore_errors=True)
        archive = git(self.repo, "archive", "--format=tar", self.rev)
        self.source.mkdir()
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
            tar.extractall(self.source, filter="data")
        # Archive mtimes are the commit time; cargo would call a mutated build fresh.
        for path in self.source.rglob("*"):
            if not path.is_symlink():
                os.utime(path)

    def cargo(self, *args):
        env = dict(os.environ)
        env.setdefault("CARGO_PROFILE_DEV_DEBUG", "0")
        env["RUSTUP_AUTO_INSTALL"] = "0"
        done = run(["cargo", *args], cwd=self.source, env=env, stdout=subprocess.PIPE, text=True)
        if done.returncode:
            raise Broken(f"cargo {' '.join(args)} exited {done.returncode}")
        return done.stdout

    def build(self, label, *selector):
        """Builds one test target and keeps its binary where nobody can run it."""
        output = self.cargo(
            "test", "-p", "evo-engine", "--offline", "--locked", "--no-run", *selector,
            "--target-dir", str(self.target),
            "--message-format=json-render-diagnostics",
        )
        found = [
            message["executable"]
            for message in map(json.loads, output.splitlines())
            if message.get("reason") == "compiler-artifact"
            and message.get("executable")
            and message["profile"]["test"]
        ]
        if len(found) != 1:
            raise Broken(f"expected one test binary for {selector}, got {found}")
        binary = self.work / f"test-{label}"
        shutil.copy(found[0], binary)
        binary.chmod(0o755)
        return binary

    def run_test(self, binary, name, data=None, phase=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith("RSIA_")}
        env["TMPDIR"] = str(self.scratch)
        if phase:
            env["RSIA_TARGET_DECOUPLING_DIR"] = str(data)
            env["RSIA_TARGET_DECOUPLING_PHASE"] = phase
        done = run(
            [str(binary), "--exact", name], cwd=self.source / "crates/evo-engine", env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
            **self.as_nobody,
        )
        # The last one: what a failing test printed comes before libtest's own.
        summaries = SUMMARY.findall(done.stdout)
        counts = summaries[-1] if summaries else None
        passed = counts == ("1", "0", "0") and done.returncode == 0
        failed = counts == ("0", "1", "0") and done.returncode != 0
        if not (passed or failed):
            raise Broken(f"test {name} did not run to one result\n{done.stdout}")
        return passed, done.stdout

    def expect_pass(self, *args, **kwargs):
        passed, output = self.run_test(*args, **kwargs)
        if not passed:
            raise Mismatch(f"expected a pass\n{output}")

    def expect_failure(self, reason, *args, **kwargs):
        passed, output = self.run_test(*args, **kwargs)
        if passed or reason not in output:
            raise Mismatch(f"expected a failure mentioning {reason!r}\n{output}")

    def data_dir(self, name):
        data = self.work / name
        data.mkdir()
        if self.as_nobody:
            os.chown(data, self.as_nobody["user"], self.as_nobody["group"])
        return data

    def append_byte(self, relative):
        path = self.source / relative
        if not path.is_file():
            raise Broken(f"cannot find {relative}")
        with open(path, "ab") as handle:
            handle.write(b"\n")

    def alter_snapshot(self, change):
        path = self.source / STORAGE
        text = path.read_text()
        if text.count(SNAPSHOT_ANCHOR) != 1:
            raise Broken("cannot find where the snapshot is assembled")
        path.write_text(text.replace(SNAPSHOT_ANCHOR, change + SNAPSHOT_ANCHOR))

    def add_member(self):
        lock = self.source / "Cargo.lock"
        before = set(lock.read_text().strip().split("\n\n"))
        crate = self.source / "crates" / PROBE
        (crate / "src").mkdir(parents=True)
        (crate / "Cargo.toml").write_text(
            f'[package]\nname = "{PROBE}"\nversion = "0.0.0"\nedition = "2024"\npublish = false\n'
        )
        (crate / "src/lib.rs").write_text("")
        manifest = self.source / "Cargo.toml"
        text = manifest.read_text()
        if text.count("members = [") != 1:
            raise Broken("cannot find the workspace member list")
        manifest.write_text(text.replace("members = [", f'members = ["crates/{PROBE}", '))
        # The one call without --locked: the export's lock file has to gain the new
        # member. Nothing else may change in it, and every build stays --locked.
        self.cargo("update", "--workspace", "--offline")
        after = set(lock.read_text().strip().split("\n\n"))
        added = after - before
        if before - after or len(added) != 1 or f'name = "{PROBE}"' not in added.pop():
            raise Broken("the lock file changed beyond the new member")

    def run_case(self, case):
        self.note(f"{case}: export")
        self.export()
        if case == "build":
            self.note("build: test binaries")
            self.build("lib", "--lib")
            self.build("integration", "--test", INTEGRATION)
            return
        if case in PINNED:
            self.note(f"{case}: pin test passes on the original")
            self.expect_pass(self.build("lib", "--lib"), PIN)
            data = None
            if case == "pin-target":
                self.note(f"{case}: write with the original build")
                data = self.data_dir(case)
                original = self.build("integration", "--test", INTEGRATION)
                self.expect_pass(original, ROUND_TRIP, data, "write")
            self.note(f"{case}: pin test fails after one byte")
            self.append_byte(PINNED[case])
            self.expect_failure("contract_sources_are_frozen_per_version", self.build("lib", "--lib"), PIN)
            if data:
                self.note(f"{case}: the old control is refused by the changed build")
                changed = self.build("integration", "--test", INTEGRATION)
                self.expect_failure(
                    "unregistered config projection contract", changed, ROUND_TRIP, data, "verify"
                )
            return
        self.note(f"{case}: build the original")
        original = self.build("integration", "--test", INTEGRATION)
        data = self.data_dir(case)
        if case in SNAPSHOT_CHANGES:
            self.note(f"{case}: the original build does not refuse")
            self.expect_failure("unwrap_err", original, ROUND_TRIP, data, "refused")
            self.note(f"{case}: alter the snapshot")
            self.alter_snapshot(SNAPSHOT_CHANGES[case])
            changed = self.build("integration", "--test", INTEGRATION)
            self.note(f"{case}: execution is refused without a score")
            self.expect_pass(changed, ROUND_TRIP, self.data_dir(f"{case}-refused"), "refused")
            return
        self.note(f"{case}: write with the original build")
        self.expect_pass(original, ROUND_TRIP, data, "write")
        self.note(f"{case}: change and rebuild")
        if case == "member":
            self.add_member()
        else:
            self.append_byte(HOSTS if case == "hosts" else STORAGE)
        changed = self.build("integration", "--test", INTEGRATION)
        self.note(f"{case}: verify with the rebuilt binary")
        self.expect_pass(changed, ROUND_TRIP, data, "verify")


def run_cases(repo, rev, cases, target_dir):
    """Prints one result line for each case and returns the exit status."""
    status = 0
    pending = list(cases)
    check = None
    try:
        temporary = tempfile.TemporaryDirectory(prefix="target-decoupling-")
        try:
            work = Path(temporary.name)
            work.chmod(0o755)
            target = target_dir.resolve() if target_dir else work / "target"
            # Resolved once: the checkout may move on while the cases run.
            commit = git(repo, "rev-parse", "--verify", f"{rev}^{{commit}}").decode().strip()
            check = Check(repo.resolve(), commit, work, target)
            while pending:
                case = pending[0]
                try:
                    check.run_case(case)
                    print(f"ok: {case}", flush=True)
                except Mismatch as error:
                    status = 1
                    reason, _, detail = str(error).partition("\n")
                    print(detail, file=sys.stderr)
                    print(f"CHECK FAILED: {case}: at '{check.step}': {reason}", flush=True)
                pending.pop(0)
        finally:
            # No signal from here on may stop the removal.
            try:
                ignore_signals()
            finally:
                temporary.cleanup()
    except (Exception, Interrupted) as error:
        status = 2
        reason, _, detail = (str(error) or type(error).__name__).partition("\n")
        print(detail, file=sys.stderr)
        where = f"at '{check.step}'" if check else "at 'setup'"
        if pending:
            print(f"BUILD OR ENVIRONMENT FAILURE: {pending[0]}: {where}: {reason}")
            for case in pending[1:]:
                print(f"NOT RUN: {case}")
        else:
            print(f"BUILD OR ENVIRONMENT FAILURE: cleanup: {reason}", file=sys.stderr)
        sys.stdout.flush()
    return status


def ignore_signals():
    for each in SIGNALS:
        signal.signal(each, signal.SIG_IGN)


def interrupt(number, _frame):
    # A second signal must not cut the cleanup short.
    ignore_signals()
    raise Interrupted(f"received {signal.Signals(number).name}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog="TRIGGER_PATHS:\n  " + "\n  ".join(TRIGGER_PATHS),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("repo", type=Path, help="path of the repository checkout")
    parser.add_argument("--rev", default="HEAD", help="committed revision to check")
    parser.add_argument("--only", action="append", choices=CASES, help="run only this case")
    parser.add_argument("--target-dir", type=Path, help="kept after the run; default is temporary")
    args = parser.parse_args(argv)
    cases = list(dict.fromkeys(args.only or CASES))
    umask = os.umask(0o022)
    handlers = {each: signal.getsignal(each) for each in SIGNALS}
    for each, handler in handlers.items():
        # Under nohup a hangup stays ignored.
        if not (each == signal.SIGHUP and handler == signal.SIG_IGN):
            signal.signal(each, interrupt)
    try:
        return run_cases(args.repo, args.rev, cases, args.target_dir)
    finally:
        for each, handler in handlers.items():
            signal.signal(each, handler)
        os.umask(umask)


if __name__ == "__main__":
    sys.exit(main())
