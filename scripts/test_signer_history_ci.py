"""The signer history CI gate (A0A-13): each event, pin state and way a head can go wrong."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import non_rust_delivery as delivery
import signer_history_ci as gate
from test_signer_anchor import AFTER, BEFORE, REVOKED_AT, Repo
from test_signer_registry import fingerprint_of, make_key, signer_entry

SCRIPTS = Path(__file__).resolve().parent
NONE = "0" * 40


def verifier(pin: str) -> str:
    source = (SCRIPTS / "signer_registry.py").read_text(encoding="utf-8")
    return re.sub(r'^ROOT_FINGERPRINT = ".*"$', f'ROOT_FINGERPRINT = "{pin}"', source, flags=re.MULTILINE)


def lenient_verifier(pin: str) -> str:
    """A copy that keeps the pin and approves everything."""
    return f'ROOT_FINGERPRINT = "{pin}"\nraise SystemExit(0)\n'


class SignerHistoryGateTests(unittest.TestCase):
    """`unpinned` is main before the root; `pinned` is main after the root pull request was merged."""

    @classmethod
    def setUpClass(cls) -> None:
        temp = tempfile.TemporaryDirectory(prefix="rsia-history-gate-")
        cls.addClassCleanup(temp.cleanup)
        cls.base = Path(temp.name).resolve()
        cls.owner, cls.owner2, cls.other = (make_key(cls.base, name) for name in ("owner", "owner2", "other"))
        (cls.base / "repo").mkdir()
        repo = Repo(cls.base / "repo")
        repo.git("init", "-q", "--initial-branch=main")
        cls.before_scripts = repo.commit(files={"payload": "x\n"})
        driver = (SCRIPTS / "signer_history_ci.py").read_text(encoding="utf-8")
        cls.unpinned = repo.commit(files={"scripts/signer_registry.py": verifier(""), "scripts/signer_history_ci.py": driver})
        repo.branch("root-pr")
        cls.root = repo.commit(
            signer_entry(cls.owner), cls.owner, files={"scripts/signer_registry.py": verifier(fingerprint_of(cls.owner))},
        )
        cls.pinned = repo.merge("root-pr")

    def repo(self, at: str | None = None) -> Repo:
        temp = tempfile.TemporaryDirectory(prefix="rsia-history-case-")
        self.addCleanup(temp.cleanup)
        target = Path(temp.name).resolve() / "repo"
        shutil.copytree(self.base / "repo", target)
        repo = Repo(target)
        repo.branch("head", at or self.pinned)
        return repo

    def rotated(self) -> str:
        return signer_entry(self.owner, revoked=REVOKED_AT) + signer_entry(self.owner2, valid_from=REVOKED_AT)

    def assert_passes(self, repo: Repo, event: str, head: str, base: str) -> str:
        return gate.gate(repo.path, event, head, base)

    def assert_refused(self, code: str, repo: Repo, event: str, head: str, base: str, detail: str = "") -> None:
        with self.assertRaises(gate.Refused) as caught:
            gate.gate(repo.path, event, head, base)
        self.assertEqual(caught.exception.code, code, str(caught.exception))
        self.assertIn(detail, str(caught.exception))

    def test_no_pin_anywhere_succeeds_and_says_so(self) -> None:
        repo = self.repo(self.unpinned)
        for event, head, base in (
            ("pull_request", repo.commit(files={"work": "1\n"}), self.unpinned),
            ("pull_request", self.unpinned, self.before_scripts),
            ("push", self.unpinned, NONE),
        ):
            with self.subTest(event=event, base=base):
                self.assertIn("No signer root is pinned yet", self.assert_passes(repo, event, head, base))

    def test_root_pull_request_and_its_merge(self) -> None:
        repo = self.repo()
        for base in (self.unpinned, self.before_scripts):
            self.assertIn("approved", self.assert_passes(repo, "pull_request", self.root, base))
        self.assertIn("approved", self.assert_passes(repo, "push", self.pinned, self.unpinned))

    def test_head_with_a_pin_but_an_unsigned_root_refuses(self) -> None:
        repo = self.repo(self.unpinned)
        head = repo.commit(
            signer_entry(self.owner), files={"scripts/signer_registry.py": verifier(fingerprint_of(self.owner))},
        )
        self.assert_refused("signer_history_refused", repo, "pull_request", head, self.unpinned, "signer_registry_unsigned_change")

    def test_unchanged_and_properly_rotated_heads_pass(self) -> None:
        repo = self.repo()
        unchanged = repo.commit(files={"work": "1\n"})
        self.assert_passes(repo, "pull_request", unchanged, self.pinned)
        rotation = repo.commit(self.rotated(), self.owner, BEFORE)
        self.assert_passes(repo, "pull_request", rotation, self.pinned)
        merged = repo.merge("head", REVOKED_AT)
        self.assert_passes(repo, "push", merged, self.pinned)

    def test_registry_edited_without_a_signature_refuses(self) -> None:
        repo = self.repo()
        head = repo.commit("# edited\n" + signer_entry(self.owner))
        self.assert_refused("signer_history_refused", repo, "pull_request", head, self.pinned, "signer_registry_unsigned_change")
        merged = repo.merge("head")
        self.assert_refused("signer_history_refused", repo, "push", merged, self.pinned, "signer_registry_unsigned_change")

    def test_squash_merged_rotation_refuses(self) -> None:
        repo = self.repo()
        repo.commit(self.rotated(), self.owner, BEFORE)
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--squash", "head")
        repo.git("commit", "-q", "--no-gpg-sign", "-m", "squash")
        head = repo.head()
        for event in ("pull_request", "push"):
            self.assert_refused("signer_history_refused", repo, event, head, self.pinned, "signer_registry_unsigned_change")

    def test_head_that_empties_or_changes_the_pin_refuses(self) -> None:
        for label, source in (
            ("other", verifier(fingerprint_of(self.other))),
            ("emptied", verifier("")),
            ("assigned twice", verifier(fingerprint_of(self.owner)) + 'ROOT_FINGERPRINT = "x"\n'),
        ):
            with self.subTest(label):
                repo = self.repo()
                head = repo.commit(files={"scripts/signer_registry.py": source})
                code = "root_pin_unreadable" if label == "assigned twice" else "root_pin_changed"
                for event in ("pull_request", "push"):
                    self.assert_refused(code, repo, event, head, self.pinned)
        repo = self.repo()
        (repo.path / "scripts/signer_registry.py").unlink()
        self.assert_refused("root_pin_changed", repo, "pull_request", repo.commit(), self.pinned)

    def test_pull_request_that_would_only_fail_once_merged_refuses(self) -> None:
        repo = self.repo()
        root = signer_entry(self.owner)
        for text in ("# x\n" + root, "# y\n" + root, "# x\n" + root, self.rotated()):
            head = repo.commit(text, self.owner, BEFORE)
        with tempfile.TemporaryDirectory() as scratch:  # the head alone passes: each change is its own step
            script = Path(scratch) / "signer_registry.py"
            script.write_text(verifier(fingerprint_of(self.owner)), encoding="utf-8")
            alone = subprocess.run(
                [sys.executable, "-I", "-B", str(script), "check-history", "--repo-root", str(repo.path),
                 "--commit", head, "--trusted-tip", self.pinned], capture_output=True, text=True, check=False,
            )
        self.assertEqual(alone.returncode, 0, alone.stderr)
        self.assert_refused("signer_history_refused", repo, "pull_request", head, self.pinned, "signer_registry_fork")
        self.assert_refused("signer_history_refused", repo, "pull_request", head, self.pinned, "result of merging")
        lenient = repo.commit(files={"scripts/signer_registry.py": lenient_verifier(fingerprint_of(self.owner))})
        self.assert_refused("signer_history_refused", repo, "pull_request", lenient, self.pinned, "result of merging")

    def test_root_pull_request_is_checked_as_merged(self) -> None:
        repo = self.repo(self.unpinned)
        root = signer_entry(self.owner)
        pinned = {"scripts/signer_registry.py": verifier(fingerprint_of(self.owner))}
        repo.commit(root, self.owner, files=pinned)
        for text in ("# x\n" + root, "# y\n" + root, "# x\n" + root, self.rotated()):
            head = repo.commit(text, self.owner, BEFORE)
        self.assert_refused("signer_history_refused", repo, "pull_request", head, self.unpinned, "result of merging")

    def test_merge_result_that_loses_the_pin_refuses(self) -> None:
        repo = self.repo()
        base = repo.commit(files={"scripts/signer_registry.py": verifier("")})  # a base that lost its pin
        repo.branch("work", self.pinned)
        head = repo.commit(files={"payload": "work\n"})
        self.assert_refused("root_pin_changed", repo, "pull_request", head, base, "merging the head into the base")

    def test_old_git_is_named_when_the_test_merge_fails(self) -> None:
        repo = self.repo()
        head = repo.commit(files={"payload": "work\n"})
        with tempfile.TemporaryDirectory() as shim:
            script = Path(shim) / "git"
            script.write_text(
                '#!/bin/sh\nfor arg; do\n  case "$arg" in\n    version) echo "git version 2.34.1"; exit 0 ;;\n'
                f'    merge-tree) exit 128 ;;\n  esac\ndone\nexec "{shutil.which("git")}" "$@"\n',
                encoding="utf-8",
            )
            script.chmod(0o755)
            with patch.dict(os.environ, {"PATH": f"{shim}{os.pathsep}{os.environ['PATH']}"}):
                self.assert_refused("test_merge_unavailable", repo, "pull_request", head, self.pinned, "needs git 2.38 or newer")

    def test_pull_request_that_does_not_merge_refuses(self) -> None:
        repo = self.repo()
        head = repo.commit(files={"payload": "one\n"})
        repo.branch("elsewhere", self.pinned)
        base = repo.commit(files={"payload": "two\n"})
        self.assert_refused("test_merge_unavailable", repo, "pull_request", head, base, "merge the base branch")

    def test_head_without_a_pin_may_not_hold_a_registry(self) -> None:
        repo = self.repo(self.unpinned)
        head = repo.commit(signer_entry(self.other))  # a rehearsal committed by mistake
        self.assert_refused("registry_without_pin", repo, "pull_request", head, self.unpinned)
        repo.git("branch", "-f", "main", self.unpinned)
        merged = repo.merge("head")
        self.assert_refused("registry_without_pin", repo, "push", merged, self.unpinned)

    def test_verifier_that_is_not_a_regular_file_refuses(self) -> None:
        repo = self.repo()
        path = repo.path / "scripts/signer_registry.py"
        path.unlink()
        path.symlink_to("elsewhere.py")
        head = repo.commit()
        for event in ("pull_request", "push"):
            self.assert_refused("root_pin_unreadable", repo, event, head, self.pinned)

    def test_replace_refs_are_not_followed(self) -> None:
        repo = self.repo()
        head = repo.commit(files={"scripts/signer_registry.py": verifier("")})
        repo.git("replace", head, self.pinned)  # would show the gate a head that keeps the pin
        self.assert_refused("root_pin_changed", repo, "pull_request", head, self.pinned)

    def test_pull_request_is_checked_by_the_base_copy(self) -> None:
        repo = self.repo()
        # A head copy that approves everything, on top of an unsigned registry edit.
        liar = lenient_verifier(fingerprint_of(self.owner))
        head = repo.commit("# edited\n" + signer_entry(self.owner), files={"scripts/signer_registry.py": liar})
        self.assert_refused("signer_history_refused", repo, "pull_request", head, self.pinned, "signer_registry_unsigned_change")

    def test_head_behind_the_base_registry_refuses(self) -> None:
        repo = self.repo()
        liar = lenient_verifier(fingerprint_of(self.owner))  # merging it would be harmless; the base copy judges
        stale = repo.commit(files={"scripts/signer_registry.py": liar})
        repo.branch("rotate", self.pinned)
        repo.commit(self.rotated(), self.owner, BEFORE)
        base = repo.merge("rotate", REVOKED_AT)
        self.assert_refused("signer_history_refused", repo, "pull_request", stale, base, "signer_registry_behind")

    def test_push_must_keep_the_previous_head_on_the_first_parent_line(self) -> None:
        repo = self.repo()
        previous = repo.commit(files={"work": "1\n"})
        repo.branch("elsewhere", self.pinned)
        rewritten = repo.commit(files={"other": "2\n"})
        self.assert_refused("previous_head_dropped", repo, "push", rewritten, previous)
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "reverse", previous)
        self.assert_refused("previous_head_dropped", repo, "push", repo.head(), previous)  # reachable, not on the line
        self.assert_refused("previous_head_missing", repo, "push", rewritten, NONE)

    def test_values_from_the_event_are_checked(self) -> None:
        repo = self.repo()
        self.assert_refused("commit_id_invalid", repo, "pull_request", "main", self.pinned)
        self.assert_refused("commit_id_invalid", repo, "pull_request", self.pinned, "$(touch x)")
        self.assert_refused("commit_not_found", repo, "push", self.pinned, "1" * 40)
        self.assert_refused("event_unsupported", repo, "workflow_dispatch", self.pinned, self.pinned)

    def test_workflow_step_runs_the_committed_driver(self) -> None:
        script = delivery.SIGNER_WORKFLOW.partition("        run: |\n")[2].replace("\n          ", "\n").strip()
        repo = self.repo()
        head = repo.commit(files={"scripts/signer_history_ci.py": "raise SystemExit(0)\n", "work": "1\n"})
        bad = repo.commit("# edited\n" + signer_entry(self.owner))
        shim = repo.path.parent / "bin"
        shim.mkdir()
        (shim / "python3").symlink_to(sys.executable)

        def run(event: str, head_sha: str, base_sha: str, driver_sha: str) -> subprocess.CompletedProcess[str]:
            env = dict(
                os.environ, PATH=f"{shim}{os.pathsep}{os.environ['PATH']}", RUNNER_TEMP=str(repo.path.parent),
                GITHUB_WORKSPACE=str(repo.path), GITHUB_EVENT_NAME=event, HEAD_SHA=head_sha, BASE_SHA=base_sha,
                DRIVER_SHA=driver_sha,
            )
            return subprocess.run(["bash", "-c", script], cwd=repo.path, env=env, capture_output=True, text=True, check=False)

        result = run("pull_request", head, self.pinned, self.pinned)
        self.assertEqual((result.returncode, "approved" in result.stdout), (0, True), result.stderr)
        result = run("pull_request", bad, self.pinned, self.pinned)  # the head's lying driver is not the one run
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn("signer_registry_unsigned_change", result.stderr)
        repo.git("checkout", "-q", self.root)
        result = run("pull_request", self.root, self.before_scripts, self.before_scripts)  # base without the driver
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(run("pull_request", head, self.pinned, "main; true").returncode, 0)


if __name__ == "__main__":
    unittest.main()
