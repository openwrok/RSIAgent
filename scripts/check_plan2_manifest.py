#!/usr/bin/env python3
"""Check governance/plan2-manifest.json (plan2:A0A-14, plan2:D-91, plan2:A0A-09).

Without the documents (CI): the manifest's own format, and that every `plan2:<id>`
written in a tracked file, for an id of a clause family, is one of its clauses, and that any
other tail that starts like an id is a work-item or record number.
With --first and --second (private paths): every digest is recomputed as well.
For an independent review level, --commit also checks the approvals of the manifest
at that commit (plan2:D-117); without it they are not checked and the output says so.

Exit status: 0 agrees, 1 refused, 2 the check could not run.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import plan2_independent_review as independent
import plan2_manifest_lib as lib
from owner_approval import ApprovalError

# A tail that does not start with a letter or digit is a placeholder or no reference at all.
# Digits are those of any script (\d), letters the ASCII and full-width ones.
_ALNUM = r"A-Za-zＡ-Ｚａ-ｚ\d"
# The look-ahead takes no text, so a `plan2:` inside another's tail is looked at too.
REFERENCE_RE = re.compile(rf"plan2:(?=([{_ALNUM}][{_ALNUM}-]*))")
# Only clause families are looked up: `plan2:` also prefixes work-item and record numbers,
# and these are all the shapes of those.
CLAUSE_RE = re.compile(rf"({lib.ID_PATTERN})(?![{_ALNUM}])")
NUMBER_RE = re.compile(rf"(?:P[0-9]-[0-9]+|(?:AS|B|ER|K|RV|UV)-[0-9]{{2,}}|[AH]-[0-9])(?![{_ALNUM}])")


def repository_references(repo_root: Path) -> list[tuple[str, str]]:
    """(path, tail) of every `plan2:<id>` in a tracked file, tests of the checkers aside."""
    listing = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"], check=True, capture_output=True
    ).stdout.decode("utf-8")
    found = []
    for name in listing.split("\0"):
        path = repo_root / name
        if not name or Path(name).name.startswith("test_") or path.is_symlink() or not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\0" not in raw[:8000]:
            found += [(name, item) for item in REFERENCE_RE.findall(raw.decode("utf-8", errors="replace"))]
    return found


def check(repo_root: Path, bodies: tuple[bytes, bytes] | None, revision: str | None = None) -> dict:
    path = repo_root / lib.MANIFEST_PATH
    if not path.is_file():
        raise lib.ManifestError(f"{lib.MANIFEST_PATH} is missing")
    manifest = lib.parse_json(path.read_bytes())
    lib.check_format(manifest)
    ids = {entry["id"] for entry in manifest["clauses"]}
    unknown, malformed = set(), set()
    for name, tail in repository_references(repo_root):
        clause = CLAUSE_RE.match(tail)
        if clause:
            if clause.group(1) not in ids:
                unknown.add(f"{name}: plan2:{clause.group(1)}")
        elif not NUMBER_RE.match(tail):
            malformed.add(f"{name}: plan2:{tail}")
    problems = []
    if unknown:
        problems.append("references outside clauses: " + "; ".join(sorted(unknown)))
    if malformed:
        problems.append("references that are no id: " + "; ".join(sorted(malformed)))
    if problems:
        raise lib.ManifestError("; ".join(problems))
    if bodies is not None:
        lib.check_bodies(manifest, bodies)
    if manifest["review"]["level"] == lib.INDEPENDENT and revision is not None:
        independent.check_commit(repo_root, revision, path.read_bytes())
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check the phase-2 pin manifest.")
    parser.add_argument("--first", type=Path, help="private path of the first plan document")
    parser.add_argument("--second", type=Path, help="private path of the second plan document")
    parser.add_argument("--commit", help="check the approvals an independent level needs at this commit")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    if (args.first is None) != (args.second is None):
        parser.error("--first and --second go together")
    try:
        bodies = None if args.first is None else (args.first.read_bytes(), args.second.read_bytes())
    except OSError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    try:
        manifest = check(args.repo_root.resolve(), bodies, args.commit)
    except (lib.ManifestError, ApprovalError) as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 1
    except (OSError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    scope = "format" if bodies is None else "format and documents"
    unchecked = manifest["review"]["level"] == lib.INDEPENDENT and args.commit is None
    note = " approvals=NOT_CHECKED (批准未核对; give --commit)" if unchecked else ""
    print(f"PLAN2_MANIFEST_OK checked={scope} clauses={len(manifest['clauses'])}{note}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
