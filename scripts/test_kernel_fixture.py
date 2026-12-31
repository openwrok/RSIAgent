#!/usr/bin/env python3
"""Offline tests for fixtures/kernel-v1.0.1/generate.py. No root, no build, no checkout."""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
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

    def test_fewer_than_three_candidates_is_refused(self) -> None:
        err = io.StringIO()
        with patch.object(gen, "generate") as generate, redirect_stderr(err):
            self.assertEqual(gen.main(["--out", "/tmp/never-made", "--candidates", "2"], euid=0), 2)
        self.assertIn("at least 3", err.getvalue())
        generate.assert_not_called()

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
        "releases": 3,
        "simulated_records": [{"kind": "artifact", "schema": "s", "count": 1}],
        "host_content_witnesses": 1,
        "simulated_through_product_functions": {"execution receipt": 1},
        "in_process_public_functions": {"f": 2},
    }

    def test_fields(self) -> None:
        digest = {"sha256": "a" * 64, "method": gen.DIGEST_METHOD}
        approval = {"comment_url": "u", "comment_id": 1}
        manifest = gen.build_manifest(
            self.FACTS, approval, "b" * 64, digest, "2027-01-01T00:00:00Z", 7
        )
        self.assertEqual(manifest["tag"], "rsia-v1.0.1-kernel")
        self.assertEqual(manifest["commit"], gen.COMMIT)
        self.assertEqual(manifest["tag_object"], gen.TAG_OBJECT)
        self.assertEqual(manifest["approval"], approval)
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


FAKE_CARGO = """
import json, os, subprocess, sys, time
from pathlib import Path
box = Path(os.environ["FAKE_BOX"])
step = sys.argv[1]
record = {
    "step": step, "cwd": os.getcwd(), "pid": os.getpid(), "group": os.getpgrp(),
    "no_replace": os.environ.get("GIT_NO_REPLACE_OBJECTS"),
    "marker": Path("marker.txt").read_text(),
    "build_mode": Path("..").stat().st_mode & 0o777,
}
left = subprocess.Popen(["sleep", "60"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
record["left"] = left.pid
with (box / "cargo.log").open("a") as log:
    log.write(json.dumps(record) + "\\n")
if os.environ.get("FAKE_CARGO") == "hang":
    time.sleep(60)
if os.environ.get("FAKE_CARGO") == "fail":
    sys.exit(1)
if step == "test":
    out = Path(os.environ["GEN_DIR"])
    for name in ("bin", "ws", "sock", "data"):
        (out / name).mkdir(parents=True)
    (out / "data" / "rsia.sqlite3").write_bytes(b"stored")
    (out / "facts.json").write_text(json.dumps({"candidates": int(os.environ["GEN_CANDIDATES"])}))
"""

FAKE_GIT = """
import os, sys, time
from pathlib import Path
box = Path(os.environ["FAKE_BOX"])
words = " ".join(sys.argv[3:5])
with (box / "git.log").open("a") as log:
    log.write(f"{os.environ.get('GIT_NO_REPLACE_OBJECTS')} {os.getsid(0)} {os.getpid()} {words}\\n")
if words == os.environ.get("FAKE_GIT_FAIL"):
    sys.exit("made to fail")
if words == os.environ.get("FAKE_GIT_SLOW"):
    (box / "slow").touch()
    time.sleep(1.5)
os.execv(os.environ["FAKE_REAL_GIT"], ["git", *sys.argv[1:]])
"""

FAKE_GH = """
import json, os, sys
from pathlib import Path
if os.environ.get("FAKE_GH") == "no-answer":
    sys.exit("API rate limit exceeded")
endpoint = sys.argv[-1]
comments = (Path(os.environ["FAKE_BOX"]) / "comments.json").read_text()
print(comments if "&page=1&" in endpoint else "[]")
"""

# generate.py with its pins, checkout and build place moved into the sandbox.
DRIVER = """
import importlib.util, json, signal, sys
from pathlib import Path
source, box, repo, commit, tag_object, ignored, *argv = sys.argv[1:]
spec = importlib.util.spec_from_file_location("driven", source)
gen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gen)
signal.signal(signal.SIGINT, signal.default_int_handler)
signal.signal(signal.SIGHUP, signal.SIG_IGN if ignored == "hup" else signal.SIG_DFL)
gen.REPOSITORY, gen.COMMIT, gen.TAG_OBJECT = Path(repo), commit, tag_object
gen.BUILD_PARENT = Path(box) / "builds"
gen.lineage = lambda p: [d for d in (p, *p.parents) if d.is_relative_to(box)]
sys.exit(gen.main(argv, euid=0))
"""


def alive(pid: int) -> bool:
    try:
        stat = Path(f"/proc/{pid}/stat").read_text()
    except OSError:
        return False
    return stat.rsplit(")", 1)[1].split()[0] != "Z"


def waited(condition, seconds: float = 20) -> bool:
    end = time.monotonic() + seconds
    while not condition():
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


class Sandbox(unittest.TestCase):
    """A temporary repository with a tag, and fake cargo, git and gh on PATH."""

    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.box = Path(temp.name).resolve()
        self.box.chmod(0o755)
        real_git = shutil.which("git")
        for name in ("bin", "builds"):
            (self.box / name).mkdir()
            (self.box / name).chmod(0o755)
        for name, body in (("cargo", FAKE_CARGO), ("git", FAKE_GIT), ("gh", FAKE_GH)):
            path = self.box / "bin" / name
            path.write_text(f"#!{sys.executable}\n{body}")
            path.chmod(0o755)
        os.symlink(shutil.which("sleep"), self.box / "bin" / "sleep")
        environment = {
            "PATH": str(self.box / "bin"),
            "HOME": str(self.box / "home"),
            "FAKE_BOX": str(self.box),
            "FAKE_REAL_GIT": real_git,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_NOSYSTEM": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        patcher = patch.dict(os.environ, environment, clear=True)
        patcher.start()
        self.addCleanup(patcher.stop)

        self.repo = self.box / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        (self.repo / "crates/evo-engine/tests").mkdir(parents=True)
        (self.repo / "crates/evo-engine/tests/.keep").write_text("")
        self.commit = self.commit_marker("pinned")
        self.git("tag", "-a", "-m", "tag", gen.TAG)
        self.tag_object = self.git("rev-parse", f"refs/tags/{gen.TAG}")
        self.commit_marker("head")
        self.comments()
        self.out = self.box / "out"
        for name, value in (
            ("REPOSITORY", self.repo),
            ("COMMIT", self.commit),
            ("TAG_OBJECT", self.tag_object),
            ("BUILD_PARENT", self.box / "builds"),
            ("lineage", lambda p: [d for d in (p, *p.parents) if d.is_relative_to(self.box)]),
        ):
            patcher = patch.object(gen, name, value, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.addCleanup(self.end_left_over)

    def end_left_over(self) -> None:
        for record in self.cargo_calls():
            for pid in (record["left"], record["pid"]):
                if alive(pid):
                    os.kill(pid, signal.SIGKILL)

    def git(self, *args: str) -> str:
        identity = ["-c", "user.name=t", "-c", "user.email=t"]
        done = subprocess.run(
            [os.environ["FAKE_REAL_GIT"], "-C", str(self.repo), *identity, *args],
            capture_output=True, text=True, check=True,
        )
        return done.stdout.strip()

    def commit_marker(self, text: str) -> str:
        (self.repo / "marker.txt").write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", text)
        return self.git("rev-parse", "HEAD")

    def comments(self, *more: str) -> None:
        lines = [f"RSIA approve tag {gen.TAG} commit {self.commit} object {self.tag_object}", *more]
        listed = [
            {
                "id": number,
                "html_url": f"https://github.com/openwrok/RSIAgent/pull/1#issuecomment-{number}",
                "created_at": f"2027-01-0{number}T00:00:00Z",
                "updated_at": f"2027-01-0{number}T00:00:00Z",
                "body": body,
                "user": {"id": 367355690},
                "performed_via_github_app": None,
            }
            for number, body in enumerate(lines, 1)
        ]
        (self.box / "comments.json").write_text(json.dumps(listed))

    def main(self, *args: str, out: Path | None = None) -> tuple[int, str]:
        err = io.StringIO()
        with redirect_stderr(err), redirect_stdout(io.StringIO()):
            code = gen.main(["--out", str(out or self.out), *args], euid=0)
        return code, err.getvalue()

    def cargo_calls(self) -> list[dict]:
        log = self.box / "cargo.log"
        return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []

    def assert_cleaned(self) -> None:
        listed = self.git("worktree", "list", "--porcelain")
        self.assertEqual(listed.count("worktree "), 1, listed)
        self.assertEqual(list((self.box / "builds").iterdir()), [])
        for record in self.cargo_calls():
            for pid in (record["left"], record["pid"]):
                self.assertTrue(waited(lambda: not alive(pid), 5), f"process {pid} was left")

    def assert_refused(self, result: tuple[int, str], word: str) -> None:
        code, err = result
        self.assertEqual(code, 2, err)
        self.assertEqual(len(err.splitlines()), 1, err)
        self.assertIn(word, err)


class Run(Sandbox):
    def test_a_run_builds_the_pinned_commit_and_keeps_only_data_and_manifest(self) -> None:
        self.assertEqual(self.main(), (0, ""))
        build, test = self.cargo_calls()
        self.assertEqual((build["step"], test["step"]), ("build", "test"))
        for record in (build, test):
            self.assertEqual(record["marker"], "pinned")
            self.assertEqual(record["group"], record["pid"], "no session of its own")
            self.assertEqual(record["no_replace"], "1")
            self.assertEqual(record["build_mode"], 0o700)
            self.assertTrue(Path(record["cwd"]).is_relative_to(self.box / "builds"))
        self.assertEqual(sorted(p.name for p in self.out.iterdir()), ["data", "manifest.json"])
        self.assertEqual((self.out / "data/rsia.sqlite3").read_bytes(), b"stored")
        manifest = json.loads((self.out / "manifest.json").read_text())
        approval = manifest["approval"]
        checked = approval.pop("checked_at")
        self.assertRegex(checked, r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(
            approval,
            {
                "comment_url": "https://github.com/openwrok/RSIAgent/pull/1#issuecomment-1",
                "comment_id": 1,
                "object_id": self.tag_object,
                "commit": self.commit,
                "approved_at": "2027-01-01T00:00:00Z",
            },
        )
        self.assert_cleaned()

    def test_a_replaced_commit_is_not_built(self) -> None:
        other = self.commit_marker("replaced")
        self.git("replace", self.commit, other)
        self.assertEqual(self.main()[0], 0)
        self.assertEqual({r["marker"] for r in self.cargo_calls()}, {"pinned"})
        seen = (self.box / "git.log").read_text().splitlines()
        self.assertTrue(seen)
        self.assertEqual([line for line in seen if not line.startswith("1 ")], [])

    def test_a_failed_child_stops_the_run(self) -> None:
        os.environ["FAKE_CARGO"] = "fail"
        self.assert_refused(self.main(), "exit code 1")
        self.assertEqual(len(self.cargo_calls()), 1)
        self.assert_cleaned()

    def test_a_failed_git_command_stops_the_run(self) -> None:
        for words in ("worktree list", "worktree add"):
            with self.subTest(words):
                os.environ["FAKE_GIT_FAIL"] = words
                self.assert_refused(self.main(), "git worktree failed")
                self.assertEqual(self.cargo_calls(), [])
                self.assertEqual(list((self.box / "builds").iterdir()), [])
        os.environ["FAKE_GIT_FAIL"] = "worktree remove"
        self.assert_refused(self.main(), "git worktree failed")

    def test_git_runs_in_its_own_session(self) -> None:
        (self.box / "git.log").unlink(missing_ok=True)
        self.assertEqual(self.main(), (0, ""))
        parent_sid = os.getsid(0)
        lines = (self.box / "git.log").read_text().splitlines()
        worktree_lines = 0
        for line in lines:
            no_replace, sid, pid, *rest = line.split()
            if rest and rest[0] == "worktree":
                worktree_lines += 1
                self.assertEqual(no_replace, "1", line)
                self.assertEqual(int(sid), int(pid), f"git did not start a new session: {line}")
                self.assertNotEqual(int(sid), parent_sid, f"git shared caller session: {line}")
        self.assertGreaterEqual(worktree_lines, 3, lines)


class Approval(Sandbox):
    def assert_nothing_built(self, result: tuple[int, str], word: str) -> None:
        self.assert_refused(result, word)
        self.assertEqual(self.cargo_calls(), [])
        self.assertFalse(self.out.exists())
        self.assert_cleaned()

    def test_a_revoked_approval_is_refused(self) -> None:
        self.comments(f"RSIA revoke tag {gen.TAG}")
        self.assert_nothing_built(self.main(), "approval_revoked")

    def test_no_answer_is_refused(self) -> None:
        os.environ["FAKE_GH"] = "no-answer"
        self.assert_nothing_built(self.main(), "rate limit")

    def test_no_gh_is_refused(self) -> None:
        (self.box / "bin/gh").unlink()
        self.assert_nothing_built(self.main(), "cannot run gh")

    def test_an_approval_of_something_else_than_the_pins_is_refused(self) -> None:
        for name in ("COMMIT", "TAG_OBJECT"):
            with self.subTest(name), patch.object(gen, name, "0" * 40):
                self.assert_nothing_built(self.main(), "pinned")


class Output(Sandbox):
    def test_missing_parent(self) -> None:
        self.assert_refused(self.main(out=self.box / "absent/out"), "does not exist")

    def test_characters_that_break_a_database_uri(self) -> None:
        for name in ("a#b", "a?b", "a%20b"):
            with self.subTest(name):
                self.assert_refused(self.main(out=self.box / name), "must not contain")

    def test_long_path(self) -> None:
        self.assert_refused(self.main(out=self.box / ("x" * 90)), "longer than")

    def test_link_into_the_checkout(self) -> None:
        os.symlink(self.repo, self.box / "link")
        self.assert_refused(self.main(out=self.box / "link/out"), "inside the checkout")

    def test_every_registered_worktree(self) -> None:
        linked, other = self.box / "linked", self.box / "other"
        for tree in (linked, other):
            self.git("worktree", "add", "-q", "--detach", str(tree))
        with patch.object(gen, "REPOSITORY", linked):
            for out in (self.repo / "out", other / "out"):
                with self.subTest(out=out):
                    self.assert_refused(self.main(out=out), "inside the checkout")
        self.assertEqual(self.cargo_calls(), [])


class BuildPlace(Sandbox):
    def test_a_new_directory_given_with_build_dir(self) -> None:
        place = self.box / "builds/mine"
        self.assertEqual(self.main("--build-dir", str(place))[0], 0)
        self.assertEqual({r["cwd"] for r in self.cargo_calls()}, {str(place / "tree")})
        self.assertEqual({r["build_mode"] for r in self.cargo_calls()}, {0o700})
        self.assert_cleaned()

    def test_existing_missing_parent_or_in_checkout_is_refused(self) -> None:
        for place, word in (
            (self.box / "builds", "already exists"),
            (self.box / "absent/b", "does not exist"),
            (self.repo / "b", "inside the checkout"),
            (self.out, "--out"),
        ):
            with self.subTest(word):
                self.assert_refused(self.main("--build-dir", str(place)), word)
        self.assertEqual(self.cargo_calls(), [])
        self.assertTrue((self.box / "builds").is_dir())

    def test_build_dir_inside_another_worktree_is_refused(self) -> None:
        linked, other = self.box / "linked", self.box / "other"
        for tree in (linked, other):
            self.git("worktree", "add", "-q", "--detach", str(tree))
        with patch.object(gen, "REPOSITORY", linked):
            for place in (self.repo / "b", other / "b"):
                with self.subTest(place=place):
                    self.assert_refused(self.main("--build-dir", str(place)), "inside the checkout")
        self.assertEqual(self.cargo_calls(), [])

    def test_an_ancestor_others_can_write_to_is_refused_sticky_or_not(self) -> None:
        shared = self.box / "shared"
        (shared / "mine").mkdir(parents=True)
        (shared / "mine").chmod(0o755)
        for bits in (0o777, 0o1777, 0o775):
            with self.subTest(oct(bits)):
                shared.chmod(bits)
                result = self.main("--build-dir", str(shared / "mine/b"))
                self.assert_refused(result, "can write to")
                with patch.object(gen, "BUILD_PARENT", shared):
                    self.assert_refused(self.main(), "can write to")
        self.assertEqual(self.cargo_calls(), [])

    def test_a_target_directory_others_can_write_to_is_refused(self) -> None:
        shared = self.box / "shared"
        (shared / "target").mkdir(parents=True)
        os.environ["CARGO_TARGET_DIR"] = str(shared / "target")
        for directory in (shared, shared / "target"):
            with self.subTest(directory.name):
                directory.chmod(0o777)
                self.assert_refused(self.main(), "CARGO_TARGET_DIR")
                directory.chmod(0o755)
        self.assertEqual(self.cargo_calls(), [])
        self.assertEqual(self.main()[0], 0)

    def test_owner_and_mode(self) -> None:
        for uid, mode, expected in (
            (0, 0o755, False), (5, 0o700, False), (6, 0o700, True),
            (0, 0o775, True), (5, 0o1777, True),
        ):
            info = types.SimpleNamespace(st_uid=uid, st_mode=0o040000 | mode)
            self.assertEqual(gen.writable_by_others(info, euid=5), expected, (uid, oct(mode)))

    def test_cargo_configuration_above_the_build_tree_is_refused(self) -> None:
        for name in ("config", "config.toml"):
            for where in (self.box, self.box / "builds"):
                with self.subTest(where=where, name=name):
                    (where / ".cargo").mkdir()
                    (where / ".cargo" / name).write_text("")
                    self.assert_refused(self.main(), "cargo configuration")
                    shutil.rmtree(where / ".cargo")
        self.assertEqual(self.cargo_calls(), [])

    def test_cargo_home_is_not_counted(self) -> None:
        (self.box / ".cargo").mkdir()
        (self.box / ".cargo/config.toml").write_text("")
        os.environ["CARGO_HOME"] = str(self.box / ".cargo")
        self.assertEqual(self.main()[0], 0)


class Lineage(unittest.TestCase):
    def test_every_ancestor_up_to_the_root(self) -> None:
        self.assertEqual(gen.lineage(Path("/a/b")), [Path("/a/b"), Path("/a"), Path("/")])


class Signals(Sandbox):
    def start(self, ignored: str = "") -> subprocess.Popen:
        driver = self.box / "driver.py"
        driver.write_text(DRIVER)
        child = subprocess.Popen(
            [sys.executable, "-B", str(driver), str(SOURCE), str(self.box), str(self.repo), self.commit,
             self.tag_object, ignored, "--out", str(self.out)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        self.addCleanup(child.wait)
        self.addCleanup(child.kill)
        return child

    def test_a_stop_signal_ends_the_children_and_cleans_up(self) -> None:
        os.environ["FAKE_CARGO"] = "hang"
        for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            with self.subTest(number.name):
                (self.box / "cargo.log").unlink(missing_ok=True)
                child = self.start()
                self.assertTrue(waited(lambda: self.cargo_calls()))
                child.send_signal(number)
                self.assertEqual(child.wait(30), 128 + number)
                self.assert_cleaned()

    def test_signals_during_clean_up_do_not_break_it(self) -> None:
        os.environ["FAKE_GIT_SLOW"] = "worktree remove"
        for first in ("during the build", "during the clean-up"):
            with self.subTest(first):
                os.environ["FAKE_CARGO"] = "hang" if first == "during the build" else ""
                for name in ("cargo.log", "slow"):
                    (self.box / name).unlink(missing_ok=True)
                child = self.start()
                if first == "during the build":
                    self.assertTrue(waited(lambda: self.cargo_calls()))
                    child.send_signal(signal.SIGTERM)
                self.assertTrue(waited(lambda: (self.box / "slow").exists()))
                for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
                    child.send_signal(number)
                    time.sleep(0.1)
                self.assertEqual(child.wait(30), 128 + signal.SIGTERM)
                self.assert_cleaned()

    def test_an_ignored_hangup_stays_ignored(self) -> None:
        os.environ["FAKE_GIT_SLOW"] = "worktree remove"
        child = self.start("hup")
        self.assertTrue(waited(lambda: (self.box / "slow").exists()))
        child.send_signal(signal.SIGHUP)
        self.assertEqual(child.wait(30), 0)

    def test_subprocess_does_not_create_pycache_in_fixture_dir(self) -> None:
        pycache = SOURCE.parent / "__pycache__"
        if pycache.exists():
            shutil.rmtree(pycache)
        child = self.start()
        self.assertEqual(child.wait(30), 0)
        self.assertFalse(pycache.exists(), f"unexpected bytecode cache created at {pycache}")

    def test_critical_sections_hold_stop_signals(self) -> None:
        def reset_signal_state() -> None:
            gen.stopped = 0
            gen.holding = 0

        self.addCleanup(reset_signal_state)

        # 1. build_place finally rmtree must run inside held().
        reset_signal_state()
        completed_rmtree = False
        real_rmtree = gen.shutil.rmtree

        def guarded_rmtree(path, *args, **kwargs):
            nonlocal completed_rmtree
            self.assertGreater(gen.holding, 0)
            gen.on_stop_signal(signal.SIGTERM, None)
            real_rmtree(path, *args, **kwargs)
            completed_rmtree = True

        with patch.object(gen.shutil, "rmtree", side_effect=guarded_rmtree):
            with self.assertRaises(SystemExit) as exited:
                with gen.build_place(None) as place:
                    self.assertTrue(place.is_dir())
        self.assertTrue(completed_rmtree)
        self.assertEqual(exited.exception.code, 128 + signal.SIGTERM)

        # 2. run() Popen spawn must run inside held().
        reset_signal_state()
        spawned_and_finished = False
        real_popen = gen.subprocess.Popen

        def guarded_popen(*args, **kwargs):
            nonlocal spawned_and_finished
            self.assertGreater(gen.holding, 0)
            gen.on_stop_signal(signal.SIGTERM, None)
            proc = real_popen(*args, **kwargs)
            spawned_and_finished = True
            return proc

        with patch.object(gen.subprocess, "Popen", side_effect=guarded_popen):
            with self.assertRaises(SystemExit) as exited:
                gen.run([sys.executable, "-B", "-c", "pass"])
        self.assertTrue(spawned_and_finished)
        self.assertEqual(exited.exception.code, 128 + signal.SIGTERM)

        # 3. run() finally killpg + wait must run inside held().
        reset_signal_state()
        killed_inside_held = False
        real_killpg = gen.os.killpg

        def guarded_killpg(pgid, sig):
            nonlocal killed_inside_held
            self.assertGreater(gen.holding, 0)
            gen.on_stop_signal(signal.SIGTERM, None)
            try:
                real_killpg(pgid, sig)
            finally:
                killed_inside_held = True

        with patch.object(gen.os, "killpg", side_effect=guarded_killpg):
            with self.assertRaises(SystemExit) as exited:
                gen.run([sys.executable, "-B", "-c", "pass"])
        self.assertTrue(killed_inside_held)
        self.assertEqual(exited.exception.code, 128 + signal.SIGTERM)

        # 4. generate() git worktree add must run inside held() and still clean up.
        reset_signal_state()
        added_worktree = False
        real_git = gen.git

        def guarded_git(*args):
            nonlocal added_worktree
            if args[:2] == ("worktree", "add"):
                self.assertGreater(gen.holding, 0)
                gen.on_stop_signal(signal.SIGTERM, None)
                out = real_git(*args)
                added_worktree = True
                return out
            return real_git(*args)

        with patch.object(gen, "git", side_effect=guarded_git):
            with self.assertRaises(SystemExit) as exited:
                gen.generate(self.out, 3, None)
        self.assertTrue(added_worktree)
        self.assertEqual(exited.exception.code, 128 + signal.SIGTERM)
        self.assert_cleaned()


if __name__ == "__main__":
    unittest.main()
