"""Offline tests of the independent reviewer's comment (plan2:A0A-14). GitHub is a fake; git is real."""
from __future__ import annotations

import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import owner_approval as oa
import plan2_independent_review as independent
import plan2_manifest_lib as manifest_lib
from test_owner_approval import FakeGitHub, comment, git

REVIEWER = 4242


class IndependentReviewTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        git(self.root, "init", "-q")
        self.manifest = {
            "files": [
                {"name": "plan2-00.md", "sha256": "1" * 64, "bytes": 1},
                {"name": "plan2-01.md", "sha256": "2" * 64, "bytes": 2},
            ],
            "succession": {"effective_date_utc": "2027-01-05"},
            "review": {"level": "independent", "reviewer": REVIEWER, "record_sha256": "3" * 64},
        }
        path = self.root / independent.MANIFEST_PATH
        path.parent.mkdir(parents=True)
        path.write_text(json.dumps(self.manifest), encoding="utf-8")
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "c")
        commit = git(self.root, "rev-parse", "HEAD")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.line = f"RSIA approve file {independent.MANIFEST_PATH} commit {commit} sha256 {digest}"
        self.raw = path.read_bytes()

    def check(self, *comments, manifest=None):
        with patch.object(oa, "_run_gh", FakeGitHub(list(comments))):
            return independent._check(self.root, manifest or self.manifest)

    def by_reviewer(self, body, number=1, **override):
        return comment(body, number, user={"id": REVIEWER}, **override)

    def check_commit(self, *comments, working=None):
        with patch.object(oa, "_run_gh", FakeGitHub(list(comments))):
            return independent.check_commit(self.root, "HEAD", self.raw if working is None else working)

    def test_the_owners_and_then_the_reviewers_comment_are_needed(self):
        by_owner = comment(self.line, 1)
        self.assertIn("/pull/", self.check_commit(by_owner, self.by_reviewer(self.line, 2)))
        with self.assertRaisesRegex(independent.ManifestError, "reviewer has made no statement"):
            self.check_commit(by_owner)

    def test_without_the_owners_approval_the_whole_check_refuses(self):
        for comments in ((), (self.by_reviewer(self.line),)):
            with self.assertRaises(oa.ApprovalError) as caught:
                self.check_commit(*comments)
            self.assertEqual(caught.exception.code, "approval_missing")

    def test_the_checked_manifest_is_the_committed_one(self):
        changed = self.raw.replace(b"2027-01-05", b"2027-02-01")
        with self.assertRaisesRegex(independent.ManifestError, "differs from the file at commit"):
            self.check_commit(comment(self.line, 1), self.by_reviewer(self.line, 2), working=changed)

    def test_an_integer_too_long_to_read_is_refused(self):
        with self.assertRaises(independent.ManifestError):
            independent.parse_json(b'{"bytes": ' + b"9" * 5000 + b"}")

    def test_a_repeated_key_is_named(self):
        self.assertEqual(independent.parse_json(b'{"a": 1, "b": {"a": 2}}'), {"a": 1, "b": {"a": 2}})
        with self.assertRaisesRegex(independent.ManifestError, "repeats a key"):
            independent.parse_json(b'{"a": 1, "a": 2}')

    def test_numbers_outside_json_are_refused(self):
        self.assertEqual(independent.parse_json(b'[-1.5e3, "NaN"]'), [-1500.0, "NaN"])
        for constant in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(constant=constant), self.assertRaisesRegex(independent.ManifestError, "not a JSON number"):
                independent.parse_json(b'{"bytes": ' + constant + b"}")

    def test_overflowing_floats_are_refused(self):
        self.assertEqual(
            manifest_lib.parse_json(b'[0.0, -1.5e3, 1.7976931348623157e308, "1e999"]'),
            [0.0, -1500.0, 1.7976931348623157e308, "1e999"],
        )
        for literal in (b"1e999", b"-1e999", b"1e309", b"-1e309", b"1.8e308"):
            raw = b'{"bytes": ' + literal + b"}"
            for parser in (independent.parse_json, manifest_lib.parse_json):
                with self.subTest(literal=literal, parser=parser.__module__):
                    with self.assertRaisesRegex(independent.ManifestError, "finite"):
                        parser(raw)

    def test_check_commit_is_the_only_entry(self):
        self.assertTrue(callable(independent.check_commit))
        self.assertFalse(hasattr(independent, "check"))

    def test_a_revision_that_cannot_be_passed_to_git_is_refused(self):
        for revision in ("HEAD\0", "\0"):
            with self.subTest(revision=revision), patch.object(oa, "_run_gh", FakeGitHub([])):
                with self.assertRaisesRegex(independent.ManifestError, "revision"):
                    independent.check_commit(self.root, revision, self.raw)

    def test_equal_review_and_digests_stay_valid_after_an_unrelated_change(self):
        later = copy.deepcopy(self.manifest)
        later["succession"]["effective_date_utc"] = "2027-02-01"
        self.assertIn("/pull/", self.check(self.by_reviewer(self.line), manifest=later))

    def test_changed_review_or_document_digest_needs_a_new_approval(self):
        for change in (
            lambda m: m["review"].update(record_sha256="4" * 64),
            lambda m: m["files"][1].update(sha256="4" * 64),
        ):
            later = copy.deepcopy(self.manifest)
            change(later)
            with self.assertRaisesRegex(independent.ManifestError, "approve again"):
                self.check(self.by_reviewer(self.line), manifest=later)

    def test_swapped_digests_or_names_of_the_two_documents_are_refused(self):
        for keys in (("sha256", "bytes"), ("name",)):
            later = copy.deepcopy(self.manifest)
            first, second = later["files"]
            for key in keys:
                first[key], second[key] = second[key], first[key]
            with self.subTest(swapped=keys), self.assertRaisesRegex(independent.ManifestError, "approve again"):
                self.check(self.by_reviewer(self.line), manifest=later)

    def test_json_nested_too_deeply_is_refused(self):
        with self.assertRaises(independent.ManifestError):
            independent.parse_json(b"[" * 100000 + b"]" * 100000)

    def test_a_reviewer_with_the_owners_id_is_refused(self):
        later = copy.deepcopy(self.manifest)
        later["review"]["reviewer"] = oa.OWNER_ID
        with self.assertRaisesRegex(independent.ManifestError, "cannot be the owner"):
            self.check(comment(self.line), manifest=later)

    def test_only_the_reviewers_own_valid_newest_line_counts(self):
        revoke = self.by_reviewer(f"RSIA revoke file {independent.MANIFEST_PATH}", 2)
        for comments in (
            (),
            (comment(self.line),),
            (self.by_reviewer(self.line, performed_via_github_app={"slug": "x"}),),
            (self.by_reviewer(self.line, updated_at="2027-07-01T00:00:00Z"),),
            (self.by_reviewer(self.line), revoke),
        ):
            with self.assertRaises(independent.ManifestError):
                self.check(*comments)


if __name__ == "__main__":
    unittest.main()
