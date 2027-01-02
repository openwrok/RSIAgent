"""The reviewer's comment behind `review.level = independent` (plan2:D-117, plan2:A0A-14).

The reviewer writes, from their own account, the same one line the owner writes,
for the manifest file. Later changes to the manifest keep the level while the
`review` object and each document's name, digest and size equal those of the
approved commit.
The reading and the validity rules are those of owner_approval.py; only the
author differs, and it is never the owner.

`check_commit` is the entry. It reads the manifest from the commit being
checked, requires the working file to hold the same bytes and the owner to have
approved them, and only then asks for the reviewer's comment. The order matters:
the account asked is the one `review.reviewer` names, so the comment check alone
does not say who the reviewer is, and it is private to this module. A caller treats `owner_approval.ApprovalError` as a
refusal too; it is raised, among other cases, when a commit cannot be found.
"""
from __future__ import annotations

import json
import math
from pathlib import Path

import owner_approval as oa

MANIFEST_PATH = "governance/plan2-manifest.json"


class ManifestError(ValueError):
    """Refusal. The message holds ids, keys and numbers, never document text."""


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict:
    keys = [key for key, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ManifestError("a JSON object repeats a key")
    return dict(pairs)


def _no_constant(name: str) -> object:
    raise ManifestError(f"{name} is not a JSON number")


def _finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ManifestError("non-finite JSON number")
    return value


def parse_json(raw: bytes) -> object:
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_no_duplicates,
            parse_constant=_no_constant,
            parse_float=_finite_float,
        )
    except ManifestError:
        raise
    except (ValueError, RecursionError) as error:
        raise ManifestError("not valid JSON") from error


def _reviewer_comments(reviewer: int) -> list[oa.Comment]:
    listed = oa._read_comments()
    if oa._read_comments() != listed:
        raise oa.ApprovalError("approval_source_error", "the comments changed between two readings")
    return [comment for comment, user_id, no_app in listed if user_id == reviewer and no_app]


def _pinned(manifest: object) -> tuple:
    try:
        files = [(entry["name"], entry["sha256"], entry["bytes"]) for entry in manifest["files"]]
        return manifest["review"], files
    except (KeyError, TypeError) as error:
        raise ManifestError("the manifest lacks review or files") from error


def check_commit(repo_root: Path, revision: str, working_bytes: bytes) -> str:
    """The owner's approval of the manifest at one commit, then the reviewer's comment.

    Return the address of the reviewer's deciding comment, or refuse.
    """
    try:
        listing = oa._git(repo_root, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}")
    except ValueError as error:  # a NUL byte, for one, cannot be a process argument
        raise ManifestError("the revision cannot be passed to git") from error
    commit = listing.decode("ascii").strip()
    raw = oa._git(repo_root, "cat-file", "blob", f"{commit}:{MANIFEST_PATH}")
    if raw != working_bytes:
        raise ManifestError(f"{MANIFEST_PATH} differs from the file at commit {commit}")
    oa.verify_file(repo_root, commit, MANIFEST_PATH)
    return _check(repo_root, parse_json(raw))


def _check(repo_root: Path, manifest: dict) -> str:
    """Return the address of the reviewer's deciding comment, or refuse."""
    pinned = _pinned(manifest)
    reviewer = pinned[0].get("reviewer") if isinstance(pinned[0], dict) else None
    if type(reviewer) is not int or reviewer <= 0:
        raise ManifestError("review.reviewer must be a numeric account id")
    if reviewer == oa.OWNER_ID:
        raise ManifestError("an independent reviewer cannot be the owner")
    about = [c for c in _reviewer_comments(reviewer) if oa._concerns(c.body, MANIFEST_PATH)]
    if not about:
        raise ManifestError("the reviewer has made no statement about the manifest")
    newest = max(about, key=lambda c: (c.created_at, c.comment_id))
    refusal = oa._refusal(repo_root, newest, "file", MANIFEST_PATH, {})
    if refusal:
        raise ManifestError(f"the newest statement of the reviewer ({newest.url}) {refusal[1]}")
    commit = oa._parse(newest.body)["commit"]
    approved = parse_json(oa._git(repo_root, "cat-file", "blob", f"{commit}:{MANIFEST_PATH}"))
    if _pinned(approved) != pinned:
        raise ManifestError("review or document digests differ from what the reviewer approved; approve again")
    return newest.url
