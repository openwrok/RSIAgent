#!/usr/bin/env python3
"""The signer history gate of .github/workflows/signer-history.yml (A0A-13). Standard library only.

Reads GITHUB_EVENT_NAME, HEAD_SHA (pull request head, or pushed head) and BASE_SHA (pull request base,
or previous head of the pushed branch). It picks the commit whose copy of scripts/signer_registry.py
does the check, and runs that committed copy, never a working-tree file:

- pull request, base pins a root key: the base's copy, head against base;
- pull request, base pins none: the head's copy, head against itself;
- push: the pushed copy, the new head against itself, and the previous head on its first-parent line.

A pull request is checked twice: its head, and the result of merging the head into the base, which the
gate computes itself from those two commits. The second check catches what only appears on the base's
first-parent line after the merge, and no later commit could repair.

Once the base pins a key, a head that empties or changes the pin fails. With no pin at the head it
succeeds, unless the head holds a signer registry: one that reaches main unpinned blocks the real root.
This guard catches mistakes; a pull request can change the workflow or this file.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

VERIFIER_PATH = "scripts/signer_registry.py"
REGISTRY_PATH = "governance/signers.toml"
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
ASSIGNMENT_RE = re.compile(r"^[ \t]*ROOT_FINGERPRINT[ \t]*(?::[^=\n]*)?=(?!=).*$", re.MULTILINE)
PIN_LINE_RE = re.compile(r'ROOT_FINGERPRINT = "([^"\\\n]*)"')
NO_PREVIOUS_HEAD = "0" * 40


class Refused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _git(repo_root: Path, *args: str, **extra_env: str) -> subprocess.CompletedProcess[bytes]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_GRAFT_FILE=os.devnull, **extra_env)
    return subprocess.run(
        ["git", "-C", str(repo_root), *args], env=env, stdin=subprocess.DEVNULL, capture_output=True, check=False,
    )


def _commit(repo_root: Path, value: str, what: str) -> str:
    if not COMMIT_RE.fullmatch(value):
        raise Refused("commit_id_invalid", f"{what} is not a 40-hex commit id")
    found = _git(repo_root, "cat-file", "-t", value)
    if found.returncode != 0 or found.stdout.strip() != b"commit":
        raise Refused("commit_not_found", f"{what} {value} is not a commit of this clone")
    return value


def _verifier(repo_root: Path, commit: str) -> bytes | None:
    """The verifier committed at `commit`, or None when that commit has none."""
    listing = _git(repo_root, "ls-tree", "--full-tree", commit, "--", VERIFIER_PATH)
    if listing.returncode != 0:
        raise Refused("history_unreadable", f"cannot read the tree of {commit}")
    if not listing.stdout:
        return None
    mode, kind, oid = listing.stdout.split(b"\t")[0].decode("ascii").split()
    blob = _git(repo_root, "cat-file", "blob", oid)
    if kind != "blob" or mode not in ("100644", "100755") or blob.returncode != 0:
        raise Refused("root_pin_unreadable", f"{VERIFIER_PATH} at {commit} is not a readable regular file")
    return blob.stdout


def pin_of(source: bytes | None) -> str:
    """The pinned fingerprint, "" when there is none. Anything but one plain assignment is refused."""
    if source is None:
        return ""
    assignments = ASSIGNMENT_RE.findall(source.decode("utf-8", errors="replace"))
    if not assignments:
        return ""
    plain = PIN_LINE_RE.fullmatch(assignments[0])
    if len(assignments) != 1 or plain is None:
        raise Refused("root_pin_unreadable", f'{VERIFIER_PATH} must assign ROOT_FINGERPRINT = "..." exactly once')
    return plain[1]


def _test_merge(repo_root: Path, base: str, head: str) -> str:
    """The commit that merging `head` into `base` would make, computed here so that it cannot be stale."""
    merged = _git(repo_root, "merge-tree", "--write-tree", base, head)
    if merged.returncode != 0:
        version = _git(repo_root, "version").stdout.decode("utf-8", errors="replace").strip()
        number = re.search(r"(\d+)\.(\d+)", version)
        if number and (int(number[1]), int(number[2])) < (2, 38):
            raise Refused(
                "test_merge_unavailable",
                f"checking the result of a merge needs git 2.38 or newer; this runner has {version}",
            )
        raise Refused(
            "test_merge_unavailable",
            f"cannot merge {head} into {base} to check the result; merge the base branch into the pull request",
        )
    tree = merged.stdout.split(b"\n", 1)[0].decode("ascii")
    identity = {f"GIT_{role}_{part}": "signer-history" for role in ("AUTHOR", "COMMITTER") for part in ("NAME", "EMAIL")}
    commit = _git(repo_root, "commit-tree", "--no-gpg-sign", tree, "-p", base, "-p", head, "-m", "test merge", **identity)
    if commit.returncode != 0:
        raise Refused("test_merge_unavailable", f"cannot record the test merge of {head} into {base}")
    return commit.stdout.decode("ascii").strip()


def _check_history(repo_root: Path, verifier: bytes, commit: str, tip: str) -> str:
    with tempfile.TemporaryDirectory(prefix="rsia-signer-history-") as scratch:
        script = Path(scratch) / "signer_registry.py"
        script.write_bytes(verifier)
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(script), "check-history", "--repo-root", str(repo_root),
             "--commit", commit, "--trusted-tip", tip],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
        )
    if result.returncode != 0:
        raise Refused("signer_history_refused", (result.stderr or result.stdout).strip())
    return result.stdout.strip()


def gate(repo_root: Path, event: str, head: str, base: str) -> str:
    """Return the success message, or raise Refused."""
    if event not in ("pull_request", "push"):
        raise Refused("event_unsupported", "only pull_request and push are checked")
    repo_root = repo_root.resolve()
    head = _commit(repo_root, head, "HEAD_SHA")
    created = event == "push" and base == NO_PREVIOUS_HEAD
    head_source = _verifier(repo_root, head)
    base_source = None if created else _verifier(repo_root, _commit(repo_root, base, "BASE_SHA"))
    base_pin = pin_of(base_source)
    head_pin = pin_of(head_source)
    if base_pin and head_pin != base_pin:
        raise Refused("root_pin_changed", "the base pins a root key and the head empties or changes it")
    if not head_pin:
        registry = _git(repo_root, "ls-tree", "--full-tree", head, "--", REGISTRY_PATH)
        if registry.returncode != 0:
            raise Refused("history_unreadable", f"cannot read the tree of {head}")
        if registry.stdout:
            raise Refused("registry_without_pin", f"the head holds {REGISTRY_PATH} but pins no root key")
        return "No signer root is pinned yet; there is no signer history to check."
    if event == "push":
        if created:
            raise Refused("previous_head_missing", "a push with no previous head cannot be checked")
        line = _git(repo_root, "rev-list", "--first-parent", head)
        if line.returncode != 0 or base.encode() not in line.stdout.split():
            raise Refused("previous_head_dropped", f"{base} is not on the first-parent line of {head}")
        return _check_history(repo_root, head_source, head, head)
    message = _check_history(repo_root, base_source if base_pin else head_source, head, base if base_pin else head)
    merge = _test_merge(repo_root, base, head)
    merged_source = _verifier(repo_root, merge)
    if pin_of(merged_source) != head_pin:
        raise Refused("root_pin_changed", "merging the head into the base would empty or change the pin")
    try:
        if base_pin:
            _check_history(repo_root, base_source, merge, base)
        else:
            _check_history(repo_root, merged_source, merge, merge)
    except Refused as exc:
        raise Refused(exc.code, f"the head passes, but not the result of merging it into the base: {exc}") from exc
    return message


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Signer history gate for CI (values come from the environment).")
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    args = parser.parse_args(argv)
    try:
        print(gate(args.repo_root, *(os.environ.get(name, "") for name in ("GITHUB_EVENT_NAME", "HEAD_SHA", "BASE_SHA"))))
    except (Refused, OSError, UnicodeError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
