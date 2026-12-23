"""Trust anchor and owner helper counterexamples (A0A-13), with throwaway keys only."""
from __future__ import annotations

import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import signer_registry as registry
import signer_root
from test_signer_registry import fingerprint_of, make_key, signer_entry

SCRIPTS = Path(__file__).resolve().parent
ROOT_AT = "2027-02-01T00:00:00Z"
BEFORE = "2027-02-10T00:00:00Z"
BACKDATED = "2027-02-15T00:00:00Z"
ROT_COMMIT = "2027-02-28T00:00:00Z"
REVOKED_AT = "2027-03-01T00:00:00Z"
AFTER = "2027-03-05T00:00:00Z"


class Repo:
    def __init__(self, path: Path) -> None:
        self.path = path

    def git(self, *args: str, key: Path | None = None, date: str = ROOT_AT, extra_env: dict[str, str] | None = None) -> str:
        env = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
        env.update(
            GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_SYSTEM=os.devnull,
            GIT_AUTHOR_NAME="Fixture", GIT_AUTHOR_EMAIL="fixture@example.invalid",
            GIT_COMMITTER_NAME="Fixture", GIT_COMMITTER_EMAIL="fixture@example.invalid",
            GIT_AUTHOR_DATE=date, GIT_COMMITTER_DATE=date,
        )
        env.update(extra_env or {})
        signing = ["-c", "gpg.format=ssh", "-c", "gpg.ssh.program=ssh-keygen", "-c", f"user.signingkey={key}"] if key else []
        return subprocess.run(
            ["git", "-C", str(self.path), *signing, *args], env=env, check=True, capture_output=True, text=True,
            stdin=subprocess.DEVNULL,
        ).stdout.strip()

    def head(self) -> str:
        return self.git("rev-parse", "HEAD")

    def commit(self, entries: str | None = None, key: Path | None = None, date: str = ROOT_AT, *, files: dict[str, str] | None = None) -> str:
        changes = dict(files or {})
        if entries is not None:
            changes[registry.SIGNERS_PATH] = entries
        for relative, text in changes.items():
            target = self.path / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "fixture", *(["-S"] if key else ["--no-gpg-sign"]), key=key, date=date)
        return self.head()

    def tag(self, name: str, target: str, key: Path, date: str) -> None:
        self.git("tag", "-f", "-s", name, "-m", name, target, key=key, date=date)

    def branch(self, name: str, at: str = "HEAD") -> None:
        self.git("checkout", "-q", "-B", name, at)

    def merge(self, branch: str, date: str = ROOT_AT, *, key: Path | None = None) -> str:
        """Merge `branch` into main the way a pull request does: a merge commit, unsigned unless `key`."""
        self.git("checkout", "-q", "main")
        self.git("merge", "-q", "--no-ff", *(["-S"] if key else ["--no-gpg-sign"]), "-m", "merge", branch, key=key, date=date)
        return self.head()


class AnchorCase(unittest.TestCase):
    """Shared keys, and two prebuilt repositories: without and with the root registry."""

    @classmethod
    def setUpClass(cls) -> None:
        temp = tempfile.TemporaryDirectory(prefix="rsia-anchor-")
        cls.addClassCleanup(temp.cleanup)
        cls.base = Path(temp.name).resolve()
        cls.owner, cls.owner2, cls.window = (make_key(cls.base, name) for name in ("owner", "owner2", "window"))
        pinned = patch.object(registry, "ROOT_FINGERPRINT", fingerprint_of(cls.owner))
        pinned.start()
        cls.addClassCleanup(pinned.stop)
        (cls.base / "empty").mkdir()
        empty = Repo(cls.base / "empty")
        empty.git("init", "-q", "--initial-branch=main")
        empty.commit(files={"payload": "before the registry\n"})
        shutil.copytree(cls.base / "empty", cls.base / "rooted")
        rooted = Repo(cls.base / "rooted")
        rooted.branch("root-pr")
        rooted.commit(files={"payload": "unsigned work in the same pull request\n"})
        rooted.commit(signer_entry(cls.owner), cls.owner)
        rooted.merge("root-pr")

    def repo(self, template: str = "rooted") -> Repo:
        temp = tempfile.TemporaryDirectory(prefix="rsia-anchor-case-")
        self.addCleanup(temp.cleanup)
        target = Path(temp.name).resolve() / "repo"
        shutil.copytree(self.base / template, target)
        return Repo(target)

    # Registry texts
    def root(self) -> str:
        return signer_entry(self.owner)

    def rotated(self, revoked: str = REVOKED_AT) -> str:
        return signer_entry(self.owner, revoked=revoked) + signer_entry(self.owner2, valid_from=REVOKED_AT)

    def rotate(self, repo: Repo, *, signer: Path | None = None, merge: bool = True) -> str:
        repo.branch("rotate")
        commit = repo.commit(self.rotated(), signer or self.owner, ROT_COMMIT)
        return repo.merge("rotate", REVOKED_AT) if merge else commit

    # Verdicts
    def accept(self, repo: Repo, commit: str, tip: str) -> None:
        registry.verify_commit(repo.path, commit, tip)

    def refuse(self, code: str, repo: Repo, commit: str, tip: str) -> None:
        with self.assertRaises(registry.SignerRegistryError) as caught:
            registry.verify_commit(repo.path, commit, tip)
        self.assertEqual(caught.exception.code, code, caught.exception.message)

    def refuse_tag(self, code: str, repo: Repo, tag: str, tip: str) -> None:
        with self.assertRaises(registry.SignerRegistryError) as caught:
            registry.verify_tag(repo.path, tag, tip)
        self.assertEqual(caught.exception.code, code, caught.exception.message)


class TrustAnchorTests(AnchorCase):
    def test_root_through_a_pull_request_with_an_unsigned_merge(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        repo.tag("release", signed, self.owner, BEFORE)
        self.accept(repo, signed, signed)
        self.assertEqual(registry.verify_tag(repo.path, "release", signed), fingerprint_of(self.owner))
        unsigned = repo.commit(files={"budget": "2\n"}, date=BEFORE)
        self.refuse("signature_not_by_registered_key", repo, unsigned, unsigned)

    def test_root_directly_on_the_first_parent_line(self) -> None:
        repo = self.repo("empty")
        root = repo.commit(self.root(), self.owner)
        self.accept(repo, root, root)

    def test_empty_pin_refuses(self) -> None:
        repo = self.repo()
        with patch.object(registry, "ROOT_FINGERPRINT", ""):
            self.refuse("signer_root_not_pinned", repo, repo.head(), repo.head())

    def test_pin_naming_another_key_refuses(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        with patch.object(registry, "ROOT_FINGERPRINT", fingerprint_of(self.window)):
            self.refuse("signer_registry_unsigned_change", repo, signed, signed)

    def test_commit_adding_its_own_key_refuses(self) -> None:
        repo = self.repo()
        tip = repo.head()
        repo.branch("forge")
        # Two keys in use at once is not even a valid registry.
        forged = repo.commit(self.root() + signer_entry(self.window), self.window, BEFORE)
        self.refuse("signer_registry_unsigned_change", repo, forged, tip)
        repo.branch("forge", tip)
        forged = repo.commit(self.rotated(), self.owner2, BEFORE)
        self.refuse("signer_registry_unsigned_change", repo, forged, tip)

    def test_commit_substituting_its_own_key_refuses(self) -> None:
        repo = self.repo()
        tip = repo.head()
        repo.branch("forge")
        forged = repo.commit(signer_entry(self.window), self.window, BEFORE)
        self.refuse("signer_registry_unsigned_change", repo, forged, tip)

    def test_alternate_root_on_an_old_branch_refuses(self) -> None:
        repo = self.repo()
        tip = repo.head()
        repo.branch("alternate", repo.git("rev-list", "--max-parents=0", "main"))
        forged = repo.commit(signer_entry(self.window), self.window, BEFORE)
        self.refuse("signer_registry_unsigned_change", repo, forged, tip)

    def test_unsigned_registry_edit_merged_into_main_refuses(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        repo.branch("sneak")
        repo.commit(signer_entry(self.owner, valid_from="2026-01-01T00:00:00Z"))
        tip = repo.merge("sneak")
        self.refuse("signer_registry_unsigned_change", repo, signed, tip)

    def test_owner_signed_commit_on_an_unmerged_branch_is_accepted(self) -> None:
        repo = self.repo()
        tip = repo.head()
        repo.branch("binding")
        pending = repo.commit(files={"manifest": "1\n"}, key=self.owner, date=BEFORE)
        self.accept(repo, pending, tip)

    def test_rotation_through_a_pull_request(self) -> None:
        repo = self.repo()
        before = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        repo.tag("release", before, self.owner, BEFORE)
        tip = self.rotate(repo)
        self.accept(repo, before, tip)
        registry.verify_tag(repo.path, "release", tip)
        after = repo.commit(files={"budget": "2\n"}, key=self.owner2, date=AFTER)
        self.accept(repo, after, after)
        self.accept(repo, after, tip)

    def test_revoked_key_after_the_rotation_but_backdated_refuses_on_main_and_on_a_stale_branch(self) -> None:
        repo = self.repo()
        repo.git("branch", "stale")
        tip = self.rotate(repo)
        late = repo.commit(files={"budget": "late\n"}, key=self.owner, date=BACKDATED)
        self.refuse("signer_key_revoked", repo, late, late)
        repo.git("checkout", "-q", "stale")
        stale = repo.commit(files={"budget": "stale\n"}, key=self.owner, date=BACKDATED)
        self.refuse("signer_key_revoked", repo, stale, tip)

    def test_stale_branch_cannot_supply_its_own_revocation_record(self) -> None:
        repo = self.repo()
        old_tip = repo.head()
        repo.git("branch", "stale")
        tip = self.rotate(repo)
        repo.git("checkout", "-q", "stale")
        forged = repo.commit(files={"budget": "stale\n"}, key=self.owner, date=BACKDATED)
        repo.commit(self.rotated(), self.owner, BACKDATED)  # the same rotation, recorded on top of the forged commit
        # The branch's own record covers the forged commit: that is all a tip from before the rotation can see.
        self.accept(repo, forged, old_tip)
        self.refuse("signer_key_revoked", repo, forged, tip)

    def test_rotation_signed_only_by_the_new_key_refuses(self) -> None:
        repo = self.repo()
        tip = self.rotate(repo, signer=self.owner2)
        self.refuse("signer_registry_unsigned_change", repo, tip, tip)

    def test_change_signed_by_an_already_revoked_key_and_backdated_refuses(self) -> None:
        takeover = (
            signer_entry(self.owner, revoked=REVOKED_AT)
            + signer_entry(self.owner2, valid_from=REVOKED_AT, revoked="2027-03-02T00:00:00Z")
            + signer_entry(self.window, valid_from="2027-03-02T00:00:00Z")
        )
        repo = self.repo()
        rotated_tip = self.rotate(repo)
        repo.branch("takeover")
        repo.commit(takeover, self.owner, "2027-02-20T00:00:00Z")  # inside the revoked key's own window
        tip = repo.merge("takeover", AFTER)
        self.refuse("signer_registry_unsigned_change", repo, tip, tip)
        # The same change is fine when the key still in use signs it.
        repo.branch("legitimate", rotated_tip)
        legitimate = repo.commit(takeover, self.owner2, "2027-03-01T12:00:00Z")
        self.accept(repo, repo.commit(files={"budget": "1\n"}, key=self.window, date=AFTER), legitimate)

    def test_pending_rotation_on_an_unmerged_branch_is_accepted(self) -> None:
        repo = self.repo()
        tip = repo.head()
        pending = self.rotate(repo, merge=False)
        self.accept(repo, pending, tip)

    def test_branch_that_departs_from_the_trusted_registry_history_is_a_fork(self) -> None:
        repo = self.repo()
        repo.git("branch", "other")
        tip = self.rotate(repo)
        repo.git("checkout", "-q", "other")
        forked = repo.commit(
            signer_entry(self.owner, revoked=REVOKED_AT) + signer_entry(self.window, valid_from=REVOKED_AT),
            self.owner, BACKDATED,
        )
        self.refuse("signer_registry_fork", repo, forked, tip)

    def test_merge_that_restores_the_old_registry_refuses(self) -> None:
        repo = self.repo()
        repo.git("branch", "old")
        self.rotate(repo)
        repo.git("checkout", "-q", "old")
        repo.commit(files={"side": "work\n"})
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-s", "ours", "-m", "merge", "old")
        repo.git("checkout", "old", "--", registry.SIGNERS_PATH)
        repo.git("commit", "-q", "--amend", "--no-gpg-sign", "-m", "merge that restores the old registry")
        self.refuse("signer_registry_unsigned_change", repo, repo.head(), repo.head())

    def test_signed_change_that_alters_or_removes_an_entry_refuses(self) -> None:
        cases = {
            "name altered": signer_entry(self.owner, name="Somebody Else"),
            "window altered": signer_entry(self.owner, valid_from="2026-01-01T00:00:00Z"),
            "comment altered": signer_entry(self.owner, public_key=Path(f"{self.owner}.pub").read_text().strip() + " x"),
            "entry removed": signer_entry(self.owner2),
        }
        for label, text in cases.items():
            with self.subTest(label=label):
                repo = self.repo()
                repo.branch("alter")
                repo.commit(text, self.owner, BEFORE)
                tip = repo.merge("alter")
                self.refuse("signer_registry_unsigned_change", repo, tip, tip)

    def test_signed_change_that_removes_the_last_entry_refuses(self) -> None:
        repo = self.repo()
        tip = self.rotate(repo)
        repo.branch("remove")
        changed = repo.commit(signer_entry(self.owner, revoked=REVOKED_AT), self.owner2, AFTER)
        self.refuse("signer_registry_unsigned_change", repo, changed, tip)

    def test_revocation_may_move_earlier_but_not_later_or_away(self) -> None:
        later = self.rotated("2027-04-01T00:00:00Z")
        away = signer_entry(self.owner) + signer_entry(self.owner2, valid_from=REVOKED_AT, revoked=AFTER)
        repo = self.repo()
        rotated_tip = self.rotate(repo)
        for label, text in (("later", later), ("away", away)):
            with self.subTest(label=label):
                repo.branch(label, rotated_tip)
                changed = repo.commit(text, self.owner2, AFTER)
                self.refuse("signer_registry_unsigned_change", repo, changed, rotated_tip)
        repo.branch("earlier", rotated_tip)
        earlier = repo.commit(self.rotated("2027-02-20T00:00:00Z"), self.owner2, AFTER)
        self.accept(repo, earlier, rotated_tip)

    def test_signed_merge_of_several_changes_keeps_every_version(self) -> None:
        repo = self.repo()
        repo.branch("two-changes")
        noted = repo.commit("# note\n" + self.root(), self.owner, BEFORE)
        repo.commit("# note\n" + self.rotated(), self.owner, BACKDATED)
        tip = repo.merge("two-changes", BACKDATED, key=self.owner)
        self.accept(repo, noted, tip)

    def test_conflicting_sequences_to_one_registry_are_a_fork(self) -> None:
        repo = self.repo()
        root_tip = repo.head()
        for name in ("one", "two"):
            repo.branch(name, root_tip)
            repo.commit(f"# {name}\n" + self.root(), self.owner, BEFORE)
            repo.commit(self.rotated(), self.owner, BACKDATED)
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "both", "one")
        tip = repo.merge("two", BACKDATED)
        self.refuse("signer_registry_fork", repo, tip, tip)

    def test_registry_deleted_refuses(self) -> None:
        repo = self.repo()
        repo.git("rm", "-q", registry.SIGNERS_PATH)
        tip = repo.commit(key=self.owner, date=BEFORE)
        self.refuse("signer_registry_removed", repo, tip, tip)

    def test_object_without_a_registry_and_tip_without_one(self) -> None:
        repo = self.repo()
        root_tip = repo.head()
        first = repo.git("rev-list", "--max-parents=0", "main")
        self.refuse("signer_registry_missing", repo, first, root_tip)
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        self.refuse("signer_registry_missing", repo, signed, first)  # a trusted tip must hold a registry

    def test_shallow_clone_refuses(self) -> None:
        repo = self.repo()
        shallow = repo.path.parent / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "1", repo.path.as_uri(), str(shallow)], check=True, capture_output=True)
        self.refuse("shallow_clone_not_supported", Repo(shallow), repo.head(), repo.head())

    def test_old_tag_signed_again_with_a_newer_key_refuses(self) -> None:
        repo = self.repo()
        before = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        tip = self.rotate(repo)
        repo.tag("release", before, self.owner2, AFTER)
        self.refuse_tag("signature_not_by_registered_key", repo, "release", tip)

    def test_backdated_tag_is_accepted_until_the_revocation_moves_earlier(self) -> None:
        """Documented residual (docs/operations.md, leak): a new tag on an old commit can claim an old time."""
        repo = self.repo()
        before = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        tip = self.rotate(repo)
        repo.tag("eval-config-forged", before, self.owner, BACKDATED)
        registry.verify_tag(repo.path, "eval-config-forged", tip)
        repo.branch("early")
        repo.commit(self.rotated("2027-01-01T00:00:01Z"), self.owner2, AFTER)
        tip = repo.merge("early", AFTER)
        self.refuse_tag("signature_not_by_registered_key", repo, "eval-config-forged", tip)

    def test_platform_signature_by_an_unlisted_key(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        repo.branch("pr")
        repo.commit(files={"work": "1\n"}, date=BEFORE)
        tip = repo.merge("pr", BEFORE, key=self.window)
        self.accept(repo, signed, tip)  # the platform's merge commit does not disturb the path
        self.refuse("signature_not_by_registered_key", repo, tip, tip)
        header, _, body = repo.git("cat-file", "commit", signed).partition("\n\n")
        header = header.split("\ngpgsig ")[0]
        forged = repo.path.parent / "forged"
        forged.write_text(
            f"{header}\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQ==\n -----END PGP SIGNATURE-----\n\n{body}\n",
            encoding="utf-8",
        )
        openpgp = repo.git("hash-object", "-t", "commit", "-w", str(forged))
        self.refuse("signature_not_by_registered_key", repo, openpgp, tip)

    def test_trusted_tip_is_required_and_must_be_a_commit(self) -> None:
        repo = self.repo()
        head = repo.head()
        for code, tip in (
            ("trusted_tip_required", None),
            ("trusted_tip_required", ""),
            ("trusted_tip_invalid", "main"),
            ("trusted_tip_invalid", head[:12]),
            ("trusted_tip_invalid", "0" * 40),
            ("trusted_tip_invalid", repo.git("rev-parse", "HEAD^{tree}")),
        ):
            with self.subTest(tip=tip):
                self.refuse(code, repo, head, tip)
                self.refuse_tag(code, repo, "release", tip)


class RevocationWitnessTests(AnchorCase):
    """A revoked key is good only for what every signed commit revoking it descends from."""

    def forged(self, repo: Repo, text: str = "forged") -> str:
        return repo.commit(files={"budget": f"{text}\n"}, key=self.owner, date=BACKDATED)

    def test_old_key_commit_on_the_rotation_branch_after_the_rotation_commit_refuses(self) -> None:
        repo = self.repo()
        repo.branch("rotate")
        rotation = repo.commit(self.rotated(), self.owner, "2027-02-28T00:00:00Z")
        forged = self.forged(repo)
        tip = repo.merge("rotate", REVOKED_AT)
        self.refuse("signer_key_revoked", repo, forged, tip)
        self.accept(repo, rotation, tip)

    def test_old_key_commit_merged_between_the_rotation_commit_and_its_merge_refuses(self) -> None:
        repo = self.repo()
        legitimate = repo.commit(files={"work": "1\n"}, key=self.owner, date=BEFORE)
        repo.branch("rotate")
        repo.commit(self.rotated(), self.owner, "2027-02-28T00:00:00Z")
        repo.branch("other", legitimate)
        forged = self.forged(repo)
        repo.merge("other")
        tip = repo.merge("rotate", REVOKED_AT)
        self.refuse("signer_key_revoked", repo, forged, tip)
        self.accept(repo, legitimate, tip)

    def test_reversed_merge_cannot_make_a_forged_commit_history(self) -> None:
        """Main fast-forwarded to a merge whose first parent is a line from before the rotation."""
        for label, forge_after in (("forged after the merge on main", False), ("forged on the stale line", True)):
            with self.subTest(label):
                repo = self.repo()
                repo.git("branch", "stale")
                self.rotate(repo)
                if forge_after:
                    repo.git("checkout", "-q", "stale")
                forged = self.forged(repo)
                if not forge_after:
                    repo.git("checkout", "-q", "stale")
                    repo.commit(files={"side": "1\n"}, date=AFTER)
                repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "reverse", "main", date=AFTER)
                tip = repo.head()
                self.refuse("signer_key_revoked", repo, forged, tip)

    def forged_inside_rotation_branch(self, repo: Repo, *, through_a_comment: bool) -> tuple[str, str]:
        """rotation -> forged merge that keeps the old registry -> the rotation applied again, merged."""
        old = repo.head()
        repo.branch("rotate")
        rotation = repo.commit(self.rotated(), self.owner, "2027-02-28T00:00:00Z")
        repo.branch("hide", old)
        repo.git("merge", "-q", "--no-ff", "--no-commit", "-s", "ours", rotation)
        forged = self.forged(repo)  # parents: the old line and the rotation; registry: the old one
        if through_a_comment:
            repo.commit("# again\n" + self.root(), self.owner, BACKDATED)
        repo.commit(self.rotated(), self.owner, BACKDATED)
        return forged, repo.merge("hide", REVOKED_AT)

    def test_second_application_of_the_rotation_does_not_cover_a_forged_commit(self) -> None:
        for through_a_comment in (False, True):
            with self.subTest(through_a_comment=through_a_comment):
                repo = self.repo()
                forged, tip = self.forged_inside_rotation_branch(repo, through_a_comment=through_a_comment)
                self.refuse("signer_key_revoked", repo, forged, tip)

    def test_made_up_registry_on_a_side_branch_cannot_revoke(self) -> None:
        """Anyone can write a registry that lists their own key and sign a "revocation" of the owner's on it."""
        for plant_first in (False, True):
            with self.subTest("planted before the rotation" if plant_first else "planted after the rotation"):
                repo = self.repo()
                old = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
                repo.tag("release", old, self.owner, BEFORE)
                if not plant_first:
                    self.rotate(repo)
                main = repo.head()
                repo.git("checkout", "-q", "--orphan", "made-up")
                repo.commit(signer_entry(self.window), date=BEFORE)
                repo.commit(signer_entry(self.window) + signer_entry(self.owner, revoked=REVOKED_AT), self.window, BEFORE)
                repo.git("checkout", "-q", "main")
                repo.git(
                    "merge", "-q", "--no-ff", "--no-gpg-sign", "--allow-unrelated-histories", "-s", "ours",
                    "-m", "innocent", "made-up",
                )
                self.assertNotEqual(repo.head(), main)
                tip = self.rotate(repo) if plant_first else repo.head()
                self.accept(repo, old, tip)
                registry.verify_tag(repo.path, "release", tip)

    def test_revocation_on_top_of_an_unsigned_registry_edit_still_counts(self) -> None:
        """The revoking commit's parent registry is on no approved path; its key is still the one in use."""
        repo = self.repo()
        old = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        start = repo.head()
        repo.branch("rotate")
        repo.commit("# draft\n" + self.root())  # unsigned
        revoking = repo.commit("# draft\n" + self.rotated(), self.owner, ROT_COMMIT)
        repo.branch("thief", start)
        repo.git(
            "merge", "-q", "--no-ff", "-S", "-s", "ours", "-m", "forged", revoking, key=self.owner, date=BACKDATED,
        )
        forged = repo.head()
        repo.branch("carry", start)
        repo.git("merge", "-q", "--no-ff", "--no-commit", "-s", "ours", forged)
        tip_registry = "# draft\n" + self.rotated()
        repo.commit(tip_registry, self.owner, ROT_COMMIT)  # the signed merge that carries the change
        tip = repo.merge("carry", REVOKED_AT)
        self.accept(repo, old, tip)
        self.refuse("signer_key_revoked", repo, forged, tip)

    def test_old_key_cannot_revoke_the_next_key(self) -> None:
        """A leaked first key adds the next key, already revoked, to the real first registry on a side branch."""
        repo = self.repo()
        early = repo.head()
        self.rotate(repo)
        work = repo.commit(files={"work": "1\n"}, key=self.owner2, date=AFTER)
        repo.tag("work", work, self.owner2, AFTER)
        repo.branch("forged", early)
        repo.commit(
            self.root() + signer_entry(self.owner2, valid_from=REVOKED_AT, revoked="2027-03-02T00:00:00Z"),
            self.owner, BEFORE,
        )
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-s", "ours", "-m", "innocent", "forged")
        later = "2027-06-01T00:00:00Z"
        repo.branch("rotate-again")
        repo.commit(
            signer_entry(self.owner, revoked=REVOKED_AT)
            + signer_entry(self.owner2, valid_from=REVOKED_AT, revoked=later)
            + signer_entry(self.window, valid_from=later),
            self.owner2, "2027-05-30T00:00:00Z",
        )
        tip = repo.merge("rotate-again", later)
        self.accept(repo, work, tip)
        registry.verify_tag(repo.path, "work", tip)

    def test_next_key_cannot_reach_what_the_old_key_signed(self) -> None:
        """A leaked second key moves the first key's revocation earlier, on a side branch that predates its work."""
        repo = self.repo()
        early = repo.head()
        old = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        self.rotate(repo)
        repo.branch("forged", early)
        repo.commit(self.rotated())  # unsigned
        repo.commit(self.rotated(revoked="2027-02-05T00:00:00Z"), self.owner2, AFTER)
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-s", "ours", "-m", "innocent", "forged")
        self.accept(repo, old, repo.head())

    def test_revocation_that_is_not_signed_by_a_registered_key_does_not_count(self) -> None:
        repo = self.repo()
        start = repo.head()
        old = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        self.rotate(repo)
        repo.branch("unapproved", start)  # the real registry, changed legally but signed by nobody registered
        repo.commit(self.rotated(), self.window, BACKDATED)
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-s", "ours", "-m", "innocent", "unapproved")
        self.accept(repo, old, repo.head())

    def test_every_revoking_commit_is_kept_not_only_one(self) -> None:
        repo = self.repo()
        old = repo.head()
        covered = []
        for name in ("one", "two"):
            repo.branch(name, old)
            covered.append(repo.commit(files={name: "1\n"}, key=self.owner, date=BACKDATED))
            repo.commit(self.rotated(), self.owner, BACKDATED)
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "both", "one")
        tip = repo.merge("two", BACKDATED)
        for commit in covered:  # each is covered by one of the two revoking commits, not by both
            self.refuse("signer_key_revoked", repo, commit, tip)

    def test_revocation_pending_on_the_objects_own_line_binds_it(self) -> None:
        repo = self.repo()
        tip = repo.head()
        repo.branch("pending")
        repo.commit(self.rotated(), self.owner, "2027-02-28T00:00:00Z")
        self.refuse("signer_key_revoked", repo, self.forged(repo), tip)

    def test_octopus_and_criss_cross_merges_keep_history_accepted(self) -> None:
        repo = self.repo()
        old = repo.commit(files={"work": "0\n"}, key=self.owner, date=BEFORE)
        branches = []
        for name in ("a", "b"):
            repo.branch(name, old)
            branches.append(repo.commit(files={name: "1\n"}, key=self.owner, date=BEFORE))
        repo.branch("rotate", old)
        repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        repo.commit(self.rotated(), self.owner, "2027-02-28T00:00:00Z")
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "octopus", "a", "b", "rotate", date=REVOKED_AT)
        self.accept(repo, old, repo.head())
        # The branches the rotation does not descend from were not covered by it, octopus or not.
        self.refuse("signer_key_revoked", repo, branches[0], repo.head())

        repo = self.repo()
        old = repo.commit(files={"work": "0\n"}, key=self.owner, date=BEFORE)
        repo.branch("side")
        repo.commit(files={"side": "1\n"}, date=BEFORE)
        side = repo.head()
        rotation_tip = self.rotate(repo)
        repo.git("checkout", "-q", "side")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "cross", rotation_tip, date=AFTER)
        repo.git("checkout", "-q", "main")
        repo.git("merge", "-q", "--no-ff", "--no-gpg-sign", "-m", "cross back", side, date=AFTER)
        tip = repo.merge("side", AFTER)
        self.accept(repo, old, tip)
        after = repo.commit(files={"work": "1\n"}, key=self.owner2, date=AFTER)
        self.accept(repo, after, after)


class HistoryCheckAndTagTests(AnchorCase):
    def check(self, code: str | None, repo: Repo, commit: str, tip: str) -> None:
        if code is None:
            registry.check_history(repo.path, commit, tip)
            return
        with self.assertRaises(registry.SignerRegistryError) as caught:
            registry.check_history(repo.path, commit, tip)
        self.assertEqual(caught.exception.code, code, caught.exception.message)

    def test_history_check_needs_no_signature_on_the_commit(self) -> None:
        repo = self.repo()
        old = repo.head()
        unsigned = repo.commit(files={"work": "1\n"})
        self.check(None, repo, unsigned, old)
        pending = self.rotate(repo, merge=False)
        self.check(None, repo, pending, old)

    def test_leak_rotation_signed_after_its_own_revocation_time_passes_the_history_check(self) -> None:
        repo = self.repo()
        old = repo.head()
        repo.branch("leak")
        rotation = repo.commit(self.rotated("2027-02-02T00:00:00Z"), self.owner, AFTER)
        self.refuse("signature_not_by_registered_key", repo, rotation, old)
        self.check(None, repo, rotation, old)
        tip = repo.merge("leak", AFTER)
        self.check(None, repo, tip, old)
        self.accept(repo, repo.commit(files={"work": "1\n"}, key=self.owner2, date=AFTER), tip)

    def test_history_check_refusals(self) -> None:
        repo = self.repo()
        old = repo.head()
        tip = self.rotate(repo)
        self.check("signer_registry_behind", repo, old, tip)
        first = repo.git("rev-list", "--max-parents=0", "main")
        self.check("signer_registry_missing", repo, first, tip)
        self.check("signer_registry_missing", repo, tip, first)
        repo.branch("edit", tip)
        edited = repo.commit("# edited\n" + self.rotated())
        self.check("signer_registry_unsigned_change", repo, edited, tip)
        with patch.object(registry, "ROOT_FINGERPRINT", ""):
            self.check("signer_root_not_pinned", repo, tip, tip)

    def test_history_check_command_line(self) -> None:
        repo = self.repo()
        head = repo.head()
        arguments = ["check-history", "--repo-root", str(repo.path), "--commit", head, "--trusted-tip", head]
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(registry.main(arguments), 0)
        self.assertIn("is approved and extends", output.getvalue())
        # A separate process runs this file as committed, where no key is pinned yet or another one is.
        result = subprocess.run(
            [sys.executable, str(SCRIPTS / "signer_registry.py"), *arguments], capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertRegex(result.stderr, "refused: signer_(root_not_pinned|registry_unsigned_change):")

    def test_tag_is_verified_only_under_its_own_name(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        repo.tag("eval-config-pilot", signed, self.owner, BEFORE)
        registry.verify_tag(repo.path, "eval-config-pilot", signed)
        repo.git("update-ref", "refs/tags/rsia-v2.2", repo.git("rev-parse", "refs/tags/eval-config-pilot"))
        self.refuse_tag("signed_tag_name_mismatch", repo, "rsia-v2.2", signed)
        repo.git("update-ref", "refs/tags/lightweight", signed)
        self.refuse_tag("signed_object_invalid", repo, "lightweight", signed)
        repo.git("tag", "-s", "nested", "-m", "nested", "eval-config-pilot", key=self.owner, date=BEFORE)
        self.refuse_tag("signed_object_invalid", repo, "nested", signed)

    def test_replace_refs_are_not_followed(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        unsigned = repo.commit(files={"budget": "2\n"}, date=BEFORE)
        repo.git("replace", unsigned, signed)
        self.refuse("signature_not_by_registered_key", repo, unsigned, signed)

    def test_grafts_are_not_followed(self) -> None:
        repo = self.repo()
        repo.git("branch", "stale")
        self.rotate(repo)
        rotation = repo.git("rev-parse", "rotate")
        repo.git("checkout", "-q", "stale")
        forged = repo.commit(files={"budget": "forged\n"}, key=self.owner, date=BACKDATED)
        parent = repo.git("rev-parse", f"{rotation}^")
        grafts = repo.path / ".git/info/grafts"
        grafts.parent.mkdir(exist_ok=True)
        grafts.write_text(f"{rotation} {parent} {forged}\n", encoding="ascii")  # claims it descends from the forgery
        self.refuse("signer_key_revoked", repo, forged, repo.git("rev-parse", "main"))

    def test_openpgp_and_x509_programs_from_the_repository_config_never_run(self) -> None:
        repo = self.repo()
        signed = repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE)
        header, _, body = repo.git("cat-file", "commit", signed).partition("\n\n")
        header = header.split("\ngpgsig ")[0]
        liar = repo.path.parent / "liar"
        liar.write_text(
            "#!/bin/sh\ncat >/dev/null\n"
            "printf '\\n[GNUPG:] NEWSIG\\n[GNUPG:] GOODSIG 0123456789ABCDEF x\\n[GNUPG:] TRUST_ULTIMATE 0 pgp\\n'\n",
            encoding="utf-8",
        )
        liar.chmod(0o755)
        for name in ("gpg.program", "gpg.openpgp.program", "gpg.x509.program"):
            repo.git("config", name, str(liar))
        for armor in ("PGP SIGNATURE", "SIGNED MESSAGE"):
            with self.subTest(armor=armor):
                forged = repo.path.parent / "forged"
                forged.write_text(
                    f"{header}\ngpgsig -----BEGIN {armor}-----\n \n iQ==\n -----END {armor}-----\n\n{body}\n",
                    encoding="utf-8",
                )
                oid = repo.git("hash-object", "-t", "commit", "-w", str(forged))
                repo.git("verify-commit", oid)  # the lying program convinces git under the repository's config
                self.refuse("signature_not_by_registered_key", repo, oid, signed)

    def test_versions_that_go_back_and_forth_are_refused_and_a_detour_is_not(self) -> None:
        x, y = "# x\n" + self.root(), "# y\n" + self.root()
        repo = self.repo()
        repo.branch("toggle")
        for text in (x, y, x, self.rotated()):
            repo.commit(text, self.owner, BEFORE)
        tip = repo.merge("toggle", BEFORE)
        self.refuse("signer_registry_fork", repo, tip, tip)

        repo = self.repo()
        repo.branch("detour")
        for text in (x, self.root(), y):  # back to where the step starts, then on
            repo.commit(text, self.owner, BEFORE)
        tip = repo.merge("detour", BEFORE)
        self.accept(repo, repo.commit(files={"budget": "1\n"}, key=self.owner, date=BEFORE), tip)

    def test_many_parallel_versions_are_searched_in_linear_time(self) -> None:
        """24 layers of two versions each: 2**24 ways through, built as objects without a work tree."""
        repo = self.repo()
        root_tip = repo.head()
        base_tree = repo.git("rev-parse", f"{root_tip}^{{tree}}")

        def tree(text: str) -> str:
            (repo.path.parent / "version").write_text(text, encoding="utf-8")
            blob = repo.git("hash-object", "-w", str(repo.path.parent / "version"))
            repo.git("read-tree", base_tree)
            repo.git("update-index", "--add", "--cacheinfo", f"100644,{blob},{registry.SIGNERS_PATH}")
            return repo.git("write-tree")

        def signed(content: str, parent: str) -> str:
            return repo.git("commit-tree", "-S", content, "-p", parent, "-m", "x", key=self.owner, date=BEFORE)

        holders, commits = [root_tip], []
        for layer in range(24):
            following = []
            for content in (tree(f"# {layer}{side}\n" + self.root()) for side in "ab"):
                built = [signed(content, holder) for holder in holders]
                commits += built
                following.append(built[0])
            holders = following
        final = tree("# end\n" + self.root())
        commits += [signed(final, holder) for holder in holders]
        parents = [argument for commit in (root_tip, *commits) for argument in ("-p", commit)]
        tip = repo.git("commit-tree", final, *parents, "-m", "all")
        started = time.monotonic()
        self.refuse("signer_registry_fork", repo, tip, tip)
        self.assertLess(time.monotonic() - started, 30)


class SignerRootHelperTests(AnchorCase):
    """scripts/signer_root.py, run as the owner runs it, on a repository holding its own copy of the scripts."""

    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        (cls.base / "owner-checkout").mkdir()
        repo = Repo(cls.base / "owner-checkout")
        repo.git("init", "-q", "--initial-branch=main")
        # The pin is reset, so these tests keep working after the real one is set.
        source = (SCRIPTS / "signer_registry.py").read_text(encoding="utf-8")
        source = re.sub(r'^ROOT_FINGERPRINT = ".*"$', 'ROOT_FINGERPRINT = ""', source, flags=re.MULTILINE)
        helper = (SCRIPTS / "signer_root.py").read_text(encoding="utf-8")
        repo.commit(files={"scripts/signer_registry.py": source, "scripts/signer_root.py": helper})

    AUTHORIZATION = (
        "# Phase 2 authorization\n\n- Authorizing party: A Developer\n- Authorized party (GitHub account): example\n"
        "- Date: 2027-01-31\n- Form: email\n- Evidence SHA-256: " + "0123456789abcdef" * 4 + "\n\n"
        "## Scope (excerpt from the original)\n\n> you may continue the project\n"
    )

    def helper(self, repo: Repo, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(repo.path / "scripts/signer_root.py"), *args],
            capture_output=True, text=True, stdin=subprocess.DEVNULL, check=False,
        )

    def write(self, repo: Repo, public_key: Path | str) -> subprocess.CompletedProcess[str]:
        return self.helper(repo, "write", "--public-key", str(public_key), "--name", 'Test "Owner"')

    def assert_refused(self, result: subprocess.CompletedProcess[str], code: str) -> None:
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(f"refused: {code}:", result.stderr)

    def written(self) -> Repo:
        repo = self.repo("owner-checkout")
        result = self.write(repo, f"{self.owner}.pub")
        self.assertEqual(result.returncode, 0, result.stderr)
        return repo

    def commit_root(self, repo: Repo, *, key: Path | None, authorization: str | None = None, extra: dict[str, str] | None = None) -> None:
        files = {signer_root.AUTHORIZATION_PATH: authorization or self.AUTHORIZATION, **(extra or {})}
        # valid_from is the time `write` ran, so the commit is dated after it.
        repo.commit(files=files, key=key, date="2099-01-01T00:00:00Z")

    def test_write_then_one_signed_commit_passes_the_self_check(self) -> None:
        repo = self.written()
        fingerprint = fingerprint_of(self.owner)
        signers = registry.parse_signer_registry((repo.path / registry.SIGNERS_PATH).read_bytes())
        self.assertEqual([(s.name, s.fingerprint, s.revoked_at_utc) for s in signers], [('Test "Owner"', fingerprint, None)])
        self.assertNotIn(" owner", signers[0].public_key)  # the key comment is not published
        self.assertIn(f'\nROOT_FINGERPRINT = "{fingerprint}"\n', (repo.path / "scripts/signer_registry.py").read_text())
        self.commit_root(repo, key=self.owner)
        result = self.helper(repo, "self-check")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(fingerprint, result.stdout)
        self.assertEqual(repo.git("status", "--porcelain"), "")

    def test_write_refuses_a_private_key_without_reading_it(self) -> None:
        repo = self.repo("owner-checkout")
        self.assert_refused(self.write(repo, self.owner), "private_key_refused")
        renamed = repo.path.parent / "renamed.pub"
        shutil.copyfile(self.owner, renamed)
        self.assert_refused(self.write(repo, renamed), "private_key_refused")
        with patch.object(Path, "open", side_effect=AssertionError("opened")), self.assertRaises(registry.SignerRegistryError) as caught:
            signer_root._read_public_key(self.owner)
        self.assertEqual(caught.exception.code, "private_key_refused")
        self.assertEqual(repo.git("status", "--porcelain"), "")

    def test_write_refuses_other_key_types(self) -> None:
        repo = self.repo("owner-checkout")
        rsa = repo.path.parent / "rsa"
        subprocess.run(["ssh-keygen", "-t", "rsa", "-b", "2048", "-N", "", "-f", str(rsa), "-q"], check=True, capture_output=True)
        self.assert_refused(self.write(repo, f"{rsa}.pub"), "signer_key_not_ed25519")
        self.assertEqual(repo.git("status", "--porcelain"), "")

    def test_write_refuses_an_existing_registry_and_an_existing_pin(self) -> None:
        repo = self.written()
        self.assert_refused(self.write(repo, f"{self.owner}.pub"), "signer_registry_exists")
        (repo.path / registry.SIGNERS_PATH).unlink()
        self.assert_refused(self.write(repo, f"{self.owner}.pub"), "root_already_pinned")
        self.assertFalse((repo.path / registry.SIGNERS_PATH).exists())

    def test_self_check_refuses_an_unpinned_head_and_a_wrong_signature(self) -> None:
        repo = self.repo("owner-checkout")
        self.assert_refused(self.helper(repo, "self-check"), "signer_root_not_pinned")
        for key in (None, self.window):
            with self.subTest(key=key and key.name):
                repo = self.written()
                self.commit_root(repo, key=key)
                self.assert_refused(self.helper(repo, "self-check"), "head_not_signed_by_pinned_key")

    def test_self_check_refuses_other_file_sets(self) -> None:
        repo = self.written()
        self.commit_root(repo, key=self.owner, extra={"unrelated": "x\n"})
        self.assert_refused(self.helper(repo, "self-check"), "root_commit_wrong_files")
        repo = self.written()
        repo.commit(key=self.owner, date="2099-01-01T00:00:00Z")  # no authorization file
        self.assert_refused(self.helper(repo, "self-check"), "root_commit_wrong_files")

    def test_self_check_refuses_an_unfilled_authorization(self) -> None:
        cases = {
            "Authorizing party": self.AUTHORIZATION.replace("A Developer", "<name>"),
            "Authorized party (GitHub account)": self.AUTHORIZATION.replace("- Authorized party (GitHub account): example\n", ""),
            "Date": self.AUTHORIZATION.replace("2027-01-31", "31/01/2027"),
            "Form": self.AUTHORIZATION.replace("Form: email", "Form:"),
            "Evidence SHA-256": self.AUTHORIZATION.replace("0123456789abcdef" * 4, "0123"),
            "Scope": self.AUTHORIZATION.replace("you may continue the project", "<excerpt>"),
        }
        self.assertEqual(signer_root.authorization_problems(self.AUTHORIZATION), [])
        for field, text in cases.items():
            with self.subTest(field=field):
                self.assertEqual(signer_root.authorization_problems(text), [field])
        repo = self.written()
        self.commit_root(repo, key=self.owner, authorization=cases["Scope"])
        self.assert_refused(self.helper(repo, "self-check"), "authorization_incomplete")

    def test_write_refuses_the_example_name(self) -> None:
        repo = self.repo("owner-checkout")
        for name in ("YOUR NAME OR HANDLE", "your name or handle", "<name>"):
            with self.subTest(name=name):
                result = self.helper(repo, "write", "--public-key", f"{self.owner}.pub", "--name", name)
                self.assert_refused(result, "placeholder_left")
                self.assertEqual(len(result.stderr.strip().splitlines()), 1, result.stderr)
        self.assertEqual(repo.git("status", "--porcelain"), "")

    def test_self_check_refuses_example_texts_in_the_authorization_file(self) -> None:
        for left in ("YOUR NAME OR HANDLE", "YOUR EMAIL", "example <account>"):
            with self.subTest(left=left):
                repo = self.written()
                text = self.AUTHORIZATION.replace("- Authorized party (GitHub account): example", f"- Authorized party (GitHub account): {left}")
                self.commit_root(repo, key=self.owner, authorization=text)
                self.assert_refused(self.helper(repo, "self-check"), "placeholder_left")
        repo = self.written()  # a placeholder outside the six fields and next to a filled scope line
        self.commit_root(repo, key=self.owner, authorization=self.AUTHORIZATION + "> signed, <name>\n")
        result = self.helper(repo, "self-check")
        self.assert_refused(result, "placeholder_left")
        self.assertIn('"<name>"', result.stderr)

    def test_self_check_refuses_the_example_name_in_the_registry(self) -> None:
        repo = self.written()
        path = repo.path / registry.SIGNERS_PATH
        path.write_text(path.read_text().replace('Test \\"Owner\\"', "YOUR NAME OR HANDLE"))
        self.commit_root(repo, key=self.owner)
        result = self.helper(repo, "self-check")
        self.assert_refused(result, "placeholder_left")
        self.assertIn("signers.toml", result.stderr)

    def test_self_check_refuses_example_texts_as_author_or_committer(self) -> None:
        for variable, value in (
            ("GIT_AUTHOR_NAME", "YOUR NAME OR HANDLE"), ("GIT_AUTHOR_EMAIL", "YOUR EMAIL"),
            ("GIT_COMMITTER_NAME", "YOUR NAME OR HANDLE"), ("GIT_COMMITTER_EMAIL", "YOUR EMAIL"),
        ):
            with self.subTest(variable=variable):
                repo = self.written()
                self.commit_root(repo, key=self.owner)
                repo.git(
                    "commit", "-q", "--amend", "--no-edit", "--reset-author", "-S", key=self.owner,
                    date="2099-01-01T00:00:00Z", extra_env={variable: value},
                )
                result = self.helper(repo, "self-check")
                self.assert_refused(result, "placeholder_left")
                self.assertIn(variable.split("_", 1)[1].lower().replace("_", " "), result.stderr)

    def test_every_documented_example_text_is_refused(self) -> None:
        text = (SCRIPTS.parent / "docs/operations.md").read_text(encoding="utf-8")
        for example in signer_root.EXAMPLE_TEXTS:
            self.assertIn(f'="{example}"', text)
        layout = text.split("```markdown\n")[1].split("```")[0]
        placeholders = signer_root.ANGLE_PLACEHOLDER_RE.findall(layout)
        self.assertEqual(len(placeholders), layout.count("<"))
        self.assertEqual(len(placeholders), 6)

    def test_self_check_runs_the_path_check(self) -> None:
        repo = self.written()
        self.commit_root(repo, key=self.owner)
        shallow = repo.path.parent / "shallow"
        subprocess.run(["git", "clone", "-q", "--depth", "2", repo.path.as_uri(), str(shallow)], check=True, capture_output=True)
        self.assert_refused(self.helper(Repo(shallow), "self-check"), "shallow_clone_not_supported")

    def test_documented_authorization_layout_is_the_one_the_self_check_reads(self) -> None:
        text = (SCRIPTS.parent / "docs/operations.md").read_text(encoding="utf-8")
        layout = text.split("```markdown\n")[1].split("```")[0].replace("\n   ", "\n").strip()
        self.assertEqual(
            signer_root.authorization_problems(layout),
            [*signer_root.AUTHORIZATION_FIELDS, "Scope"],
        )


if __name__ == "__main__":
    unittest.main()
