#!/usr/bin/env python3
"""Keeps governance/migration-guards.txt in step with the places that pin the migration set.

Each register line is `<path><TAB><anchor text><TAB><pinned content>`. The anchor
is the text of one line (its first ANCHOR_CHARS characters after stripping, with document names
shortened to `*.md`), never
a line number. The check fails when a tracked file holds a hit that is not
registered, or when a registered anchor no longer exists. `--write` adds the
missing hits and drops the stale ones; entries added by hand are kept.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
from pathlib import Path

REGISTER = "governance/migration-guards.txt"
MIGRATIONS = "crates/evo-storage/migrations"
ANCHOR_CHARS = 160
# An anchor keeps no document name, so the register cites no document a line cites.
DOCUMENT_NAME = re.compile(r"[^\s`\"'()\[\]|/]+\.md\b")
HISTORICAL = "historical_unchanged"
HISTORICAL_FILES = ("governance/decisions.toml",)
SKIPPED_PREFIXES = (
    MIGRATIONS + "/",
    "docs/phase2/",
    "spikes/",
    "fixtures/",
    "docs/dependency-",
)
SKIPPED_FILES = (REGISTER, "scripts/list_migration_guards.py", "scripts/test_list_migration_guards.py")

# Version lists, counts, whole-database table counts and notes on absent migrations.
PATTERNS = (
    r"\b1\s*,\s*2\s*,\s*4\s*,\s*5\s*,\s*6\s*,\s*7\b",
    r"\b0001\s*,\s*0002\b",
    r"\b0001\.\.000?\d+\b",
    r"FROZEN_MIGRATIONS\b.*[\[{=]",
    r"KNOWN_MIGRATIONS\s*=",
    r"MIGRATION_SHA384\s*=",
    r"PLAN2_MIGRATIONS_FROZEN\b",
    r"frozen_migration_count",
    r"\b(digests|expected_migrations)\.len\(\), (7|8|9)\b",
    r"\[\"tables\"\][^;]*len\(\)",
    r"(?<![0-9A-Za-z_])(?<!u\{)(?<!\\u)00(09|10)(?![0-9])",
)


def migration_digests(root: Path) -> list[str]:
    found = []
    for path in sorted((root / MIGRATIONS).glob("*.sql")):
        data = path.read_bytes()
        found += [hashlib.sha256(data).hexdigest(), hashlib.sha384(data).hexdigest()]
    return found


def anchor_of(line: str) -> str:
    text = DOCUMENT_NAME.sub("*.md", line.strip().replace("\t", " "))
    return text[:ANCHOR_CHARS].rstrip()


def tracked_files(root: Path) -> list[str]:
    output = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True,
        capture_output=True,
    ).stdout
    return sorted(set(name for name in output.decode().split("\0") if name))


def lines_of(path: Path) -> list[str]:
    try:
        return path.read_bytes().decode("utf-8").splitlines()
    except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
        return []


def find_hits(root: Path, names: list[str]) -> dict[tuple[str, str], str]:
    pattern = re.compile("|".join(f"(?:{p})" for p in PATTERNS + tuple(migration_digests(root))))
    hits: dict[tuple[str, str], str] = {}
    for name in names:
        if name in SKIPPED_FILES or name.startswith(SKIPPED_PREFIXES) or "/fixtures/" in name:
            continue
        for line in lines_of(root / name):
            match = pattern.search(line)
            if match:
                content = HISTORICAL if name in HISTORICAL_FILES else match.group(0).replace("\t", " ")
                hits.setdefault((name, anchor_of(line)), content)
    return hits


def read_register(root: Path) -> dict[tuple[str, str], str]:
    entries: dict[tuple[str, str], str] = {}
    for number, line in enumerate(lines_of(root / REGISTER), 1):
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 3 or not all(fields):
            raise ValueError(f"{REGISTER}:{number}: expected three tab-separated fields")
        key = (fields[0], fields[1])
        if key in entries:
            raise ValueError(f"{REGISTER}:{number}: repeated entry")
        entries[key] = fields[2]
    return entries


def stale_entries(root: Path, entries: dict[tuple[str, str], str]) -> list[tuple[str, str]]:
    anchors: dict[str, set[str]] = {}
    stale = []
    for name, anchor in entries:
        if name not in anchors:
            anchors[name] = {anchor_of(line) for line in lines_of(root / name)}
        if anchor not in anchors[name]:
            stale.append((name, anchor))
    return stale


def check(root: Path, names: list[str] | None = None) -> list[str]:
    entries = read_register(root)
    hits = find_hits(root, tracked_files(root) if names is None else names)
    errors = [f"unregistered guard: {name}: {anchor}" for name, anchor in sorted(hits) if (name, anchor) not in entries]
    errors += [f"stale entry: {name}: {anchor}" for name, anchor in stale_entries(root, entries)]
    return errors


def write(root: Path) -> None:
    entries = read_register(root) if (root / REGISTER).is_file() else {}
    for key in stale_entries(root, entries):
        del entries[key]
    for key, content in find_hits(root, tracked_files(root)).items():
        entries.setdefault(key, content)
    header = "# <path>\t<anchor text>\t<pinned content>; checked by scripts/list_migration_guards.py\n"
    body = "".join(f"{name}\t{anchor}\t{content}\n" for (name, anchor), content in sorted(entries.items()))
    (root / REGISTER).write_text(header + body, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", default=".")
    parser.add_argument("--write", action="store_true", help="regenerate the register")
    args = parser.parse_args(argv)
    root = Path(args.repo_root).resolve()
    if args.write:
        write(root)
    errors = check(root)
    for error in errors:
        print(error, file=sys.stderr)
    if not errors:
        print("MIGRATION_GUARDS_OK")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
