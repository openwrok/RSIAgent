#!/usr/bin/env python3
"""Index of the management-operation table rows of the frozen plan (plan2:A0A-10).

The frozen plan is not in the repository. This reads it from a path, refuses any
other bytes, and writes only line numbers and operation names to
governance/anchor-index.json. CI compares the catalog with that file; only the
tests of this script run there.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = "rsia.anchor_index.v1"
PLAN_SHA256 = "6e0ef9e3a769fb2881611fa59393a31c33c3fb5c6ed304fc896c1035f9ce71df"
SECTION = "6.1.2"
OUTPUT = "governance/anchor-index.json"
# The row of the closed control family names no operation in its cell.
CONTROL_ROW_PREFIX = "控制面登记与审阅"
CONTROL_NAME = "control.review"
NAME_RE = re.compile(r"^[a-z_]+(\.[a-z_]+)*$")


class IndexFailure(ValueError):
    """The source or the table is not what the index is defined for."""


def expand(cell: str) -> list[str]:
    """Operation names of one table cell, with `a.b/c` meaning `a.b` and `a.c`."""
    if cell.startswith(CONTROL_ROW_PREFIX):
        return [CONTROL_NAME]
    names: list[str] = []
    for part in re.sub(r"（[^）]*）", "", cell).split("；"):
        first, *others = part.strip().split("/")
        names.append(first)
        names.extend(f"{first.rsplit('.', 1)[0]}.{other}" for other in others)
    for name in names:
        if not NAME_RE.fullmatch(name):
            raise IndexFailure("a table cell does not parse into operation names")
    return names


def table_rows(text: str) -> list[dict[str, object]]:
    lines = text.split("\n")
    heads = [i for i, line in enumerate(lines) if re.match(rf"#+\s+{re.escape(SECTION)}\s", line)]
    if len(heads) != 1:
        raise IndexFailure("the table section is missing or repeated")
    at = heads[0] + 1
    while at < len(lines) and not lines[at].startswith("|"):
        at += 1
    rows: list[dict[str, object]] = []
    for number in range(at + 2, len(lines)):
        line = lines[number]
        if not line.startswith("|"):
            break
        rows.append({"line": number + 1, "names": expand(line.split("|")[1].strip())})
    if not rows:
        raise IndexFailure("the table has no rows")
    return rows


def render(raw: bytes, expected_sha256: str = PLAN_SHA256) -> str:
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise IndexFailure("the source is not the frozen plan")
    index = {"schema": SCHEMA, "v47_sha256": expected_sha256, "rows": table_rows(raw.decode("utf-8"))}
    return json.dumps(index, ensure_ascii=False, indent=2) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, help="the frozen plan file")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--check", action="store_true", help="compare instead of writing")
    args = parser.parse_args(argv)
    try:
        text = render(args.source.read_bytes())
    except (OSError, IndexFailure) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    target = args.repo_root / OUTPUT
    if args.check:
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print(f"DRIFT: {OUTPUT}", file=sys.stderr)
            return 1
        print("ANCHOR_INDEX_OK")
        return 0
    target.write_text(text, encoding="utf-8")
    print(f"ANCHOR_INDEX_GENERATED {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
