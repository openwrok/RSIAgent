#!/usr/bin/env python3
"""Write governance/plan2-manifest.json from the two private plan documents (plan2:A0A-14).

The review input is a private JSON file:
  {"plan2_version": "v…", "effective_date_utc": "YYYY-MM-DD", "level": "self",
   "reviewer": 1, "record": "path of the private review record",
   "frozen_at_utc": "…Z", "reviewed_at_utc": "…Z"}
The output holds only ids, digests, sizes, dates and a numeric account id.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

import plan2_manifest_lib as lib

REVIEW_KEYS = (
    "plan2_version",
    "effective_date_utc",
    "level",
    "reviewer",
    "record",
    "frozen_at_utc",
    "reviewed_at_utc",
)


def build(bodies: tuple[bytes, bytes], names: tuple[str, str], review_input: Path) -> dict:
    given = lib.parse_json(review_input.read_bytes())
    if not isinstance(given, dict) or set(given) != set(REVIEW_KEYS):
        raise lib.ManifestError(f"the review input must have exactly the keys {', '.join(REVIEW_KEYS)}")
    record = Path(given["record"])
    if not record.is_absolute():
        record = review_input.parent / record
    manifest = {
        "schema": lib.SCHEMA,
        "plan2_version": given["plan2_version"],
        "v47_sha256": lib.V47_SHA256,
        "files": lib.pinned_files(bodies, names),
        "clauses": lib.pinned_clauses(bodies, names),
        "succession": {"effective_date_utc": given["effective_date_utc"], "v47_sha256": lib.V47_SHA256},
        "review": {
            "level": given["level"],
            "reviewer": given["reviewer"],
            "record_sha256": lib.sha256(record.read_bytes()),
            "frozen_at_utc": given["frozen_at_utc"],
            "reviewed_at_utc": given["reviewed_at_utc"],
        },
    }
    lib.check_format(manifest)
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write the phase-2 pin manifest.")
    parser.add_argument("--first", required=True, type=Path, help="private path of the first plan document")
    parser.add_argument("--second", required=True, type=Path, help="private path of the second plan document")
    parser.add_argument("--review", required=True, type=Path, help="private review input (JSON)")
    parser.add_argument("--names", nargs=2, default=lib.DEFAULT_FILE_NAMES, help="names written into files[]")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args(argv)
    try:
        bodies = (args.first.read_bytes(), args.second.read_bytes())
        manifest = build(bodies, tuple(args.names), args.review)
        target = args.repo_root / lib.MANIFEST_PATH
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(lib.render(manifest), encoding="utf-8")
    except (OSError, lib.ManifestError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    print(f"PLAN2_MANIFEST_WRITTEN clauses={len(manifest['clauses'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
