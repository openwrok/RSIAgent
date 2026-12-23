#!/usr/bin/env python3
"""The signer history gate of .github/workflows/signer-history.yml (A0A-13). Standard library only.

Reads GITHUB_EVENT_NAME, HEAD_SHA (pull request head, or pushed head) and BASE_SHA (pull request base,
or previous head of the pushed branch). It picks the commit whose copy of scripts/signer_registry.py
does the check, and runs that committed copy, never a working-tree file:

- pull request, base pins a root key: the base's copy, head against base;
- pull request, base pins none: the head's copy, head against itself;
- push: the pushed copy, the new head against itself, and the previous head on its first-parent line.

Once the base pins a key, a head that empties or changes the pin fails. With no pin anywhere it succeeds.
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
COMMIT_RE = re.compile(r"[0-9a-f]{40}")
ASSIGNMENT_RE = re.compile(r"^[ \t]*ROOT_FINGERPRINT[ \t]*(?::[^=\n]*)?=(?!=).*$", re.MULTILINE)
PIN_LINE_RE = re.compile(r'ROOT_FINGERPRINT = "([^"\\\n]*)"')
NO_PREVIOUS_HEAD = "0" * 40


class Refused(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


def _git(repo_root: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_NO_REPLACE_OBJECTS="1", GIT_GRAFT_FILE=os.devnull)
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
        return "No signer root is pinned yet; there is no signer history to check."
    if event == "push":
        if created:
            raise Refused("previous_head_missing", "a push with no previous head cannot be checked")
        line = _git(repo_root, "rev-list", "--first-parent", head)
        if line.returncode != 0 or base.encode() not in line.stdout.split():
            raise Refused("previous_head_dropped", f"{base} is not on the first-parent line of {head}")
        return _check_history(repo_root, head_source, head, head)
    if base_pin:
        return _check_history(repo_root, base_source, head, base)
    return _check_history(repo_root, head_source, head, head)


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
