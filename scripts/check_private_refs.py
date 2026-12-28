#!/usr/bin/env python3
"""No tracked file cites a private draft (plan2:A0A-09).

Every line of a tracked file that matches the pattern must be registered in
governance/private-ref-exceptions.txt as `path<TAB>sha256 of the line<TAB>reason`.
An unregistered match fails, and so does a registered line that no longer matches.
"""
from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

# Assembled in pieces so that this file does not match its own pattern.
PATTERN = re.compile(r"0[012]\s*§|01-" r"v3|0[012]_" r"RSIAgent")
EXCEPTIONS = "governance/private-ref-exceptions.txt"


class RefFailure(ValueError):
    pass


def line_digest(line: bytes) -> str:
    return hashlib.sha256(line).hexdigest()


def tracked_files(root: Path) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True)
    return [name for name in out.stdout.decode("utf-8").split("\0") if name]


def matches(root: Path, names: list[str]) -> Counter:
    """(path, line digest) of every matching line; binary files are skipped, as `git grep` does."""
    found: Counter = Counter()
    for name in names:
        path = root / name
        if path.is_symlink() or not path.is_file():
            continue
        raw = path.read_bytes()
        if b"\0" in raw[:8000]:
            continue
        for line in raw.split(b"\n"):
            if PATTERN.search(line.decode("utf-8", errors="replace")):
                found[(name, line_digest(line))] += 1
    return found


def registered(text: str) -> Counter:
    entries: Counter = Counter()
    for number, line in enumerate(text.split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 3 or not re.fullmatch(r"[0-9a-f]{64}", parts[1]) or not parts[2].strip():
            raise RefFailure(f"{EXCEPTIONS}:{number}: expected path, line sha256 and reason, tab separated")
        entries[(parts[0], parts[1])] += 1
    return entries


def check(root: Path, names: list[str] | None = None) -> list[str]:
    path = root / EXCEPTIONS
    if not path.is_file():
        raise RefFailure(f"{EXCEPTIONS} is missing")
    allowed = registered(path.read_text(encoding="utf-8"))
    found = matches(root, tracked_files(root) if names is None else names)
    problems = [f"unregistered reference: {name} (line sha256 {digest})" for name, digest in sorted(found - allowed)]
    problems += [f"stale exception: {name} (line sha256 {digest})" for name, digest in sorted(allowed - found)]
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    try:
        problems = check(args.repo_root.resolve())
    except (OSError, RefFailure, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 2
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    print("PRIVATE_REFS_OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
