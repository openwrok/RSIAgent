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

    def check(self, *comments, manifest=None):
        with patch.object(oa, "_run_gh", FakeGitHub(list(comments))):
            return independent.check(self.root, manifest or self.manifest)

    def by_reviewer(self, body, number=1, **override):
        return comment(body, number, user={"id": REVIEWER}, **override)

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
