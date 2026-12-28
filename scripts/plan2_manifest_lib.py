"""Shared rules of the phase-2 pin manifest (plan2:D-91, plan2:D-108, plan2:D-43, plan2:A0A-14).

The two plan documents are private files. Nothing here keeps or prints their text:
only ids, line numbers and digests leave these functions.

A definition of an id is, after line endings become LF:
  - `AM`, `R`, `N`: the first table row of the first document whose first cell is the id;
  - `D`: its bold-heading block in the first document (up to the next `D` or `N`
    heading, `#` heading or rule, without trailing blank lines), else its first table row;
  - an acceptance id: its one table row in the second document.
The digest is of the definition's UTF-8 bytes with one LF after the last line.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import re

from owner_approval import OWNER_ID
from plan2_independent_review import MANIFEST_PATH, ManifestError, parse_json

SCHEMA = "rsia.plan2_manifest.v1"
V47_SHA256 = "6e0ef9e3a769fb2881611fa59393a31c33c3fb5c6ed304fc896c1035f9ce71df"
TOP_KEYS = ("schema", "plan2_version", "v47_sha256", "files", "clauses", "succession", "review")
# The one optional key (plan2:D-91): absent means the same as an empty list. The names are the
# budget validator's FLAGSHIP_LINES; a test holds the two sets equal.
OPTIONAL_KEY = "budget_flagship_lines"
FLAGSHIP_LINES = frozenset({"B-01", "B-07", "B-09", "B-12", "B-14"})
# Neutral names: the documents' own file names would be caught by the private-reference check.
DEFAULT_FILE_NAMES = ("plan2-00.md", "plan2-01.md")
ACCEPTANCE_PREFIXES = ("A0A", "G0", "MT", "A1", "H1", "H2", "H3", "B0", "A2", "A3", "A4", "LC")
# Acceptance numbers that were withdrawn and never defined.
ACCEPTANCE_GAPS = frozenset({"A0A-17"})
INDEPENDENT = "independent"
SELF = "self"
# No natural person reviewed: recorded for one version only, with no reviewer and no review time (plan2:D-118).
WAIVED = "waived"
WAIVED_ONLY_FOR = "v3.3.7"
SHA256_RE = re.compile(r"[0-9a-f]{64}")
_UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

_ACCEPTANCE = r"(?:" + "|".join(ACCEPTANCE_PREFIXES) + r")-[0-9]{2}[a-z]?"
ID_PATTERN = r"(?:AM-[0-9]{2,}|D-[0-9]{2,}|N-[0-9]{2}|R[0-9]{2}|" + _ACCEPTANCE + r")"
_ROW_RE = re.compile(rf"\|\s*(?:\*\*)?({ID_PATTERN})(?:\*\*)?\s*\|")
_HEADING_RE = re.compile(r"\*\*(D-[0-9]{2,})(?![0-9])")
_BLOCK_END_RE = re.compile(r"\*\*[DN]-\d|#{1,6}\s|---\s*$")
# The id table of the first document states the upper bound of each numbered family.
_BOUND_RES = {
    "AM": re.compile(r"(?m)^\| AM-01～AM-([0-9]+) \|"),
    "D": re.compile(r"(?m)^\| D-01～D-([0-9]+) \|"),
    "R": re.compile(r"(?m)^\| R01[–～-]R([0-9]+) \|"),
    "N": re.compile(r"(?m)^\| N-01～N-([0-9]+) \|"),
}


def sha256(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def text_of(raw: bytes) -> str:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ManifestError("a document is not UTF-8") from error
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _family(item: str) -> tuple[str, int]:
    match = re.fullmatch(r"(.+?)-?([0-9]{2,})[a-z]?", item)
    assert match, item
    return match.group(1), int(match.group(2))


def _require_ascii_digits(first: str, second: str) -> None:
    """The patterns here read ASCII digits only and would pass over any other."""
    for label, text in (("first", first), ("second", second)):
        for number, line in enumerate(text.split("\n"), 1):
            if any(char.isdecimal() and not char.isascii() for char in line):
                raise ManifestError(f"the {label} document, line {number}, has a non-ASCII digit")


def definitions(first: str, second: str) -> dict[str, tuple[int, str]]:
    """id -> (index of its document, definition text)."""
    _require_ascii_digits(first, second)
    first_lines, second_lines = first.split("\n"), second.split("\n")
    found: dict[str, tuple[int, str]] = {}
    for number, line in enumerate(first_lines):
        heading = _HEADING_RE.match(line)
        if not heading:
            continue
        item = heading.group(1)
        if item in found:
            raise ManifestError(f"{item} has two heading definitions")
        end = number + 1
        while end < len(first_lines) and not _BLOCK_END_RE.match(first_lines[end]):
            end += 1
        while end > number + 1 and not first_lines[end - 1].strip():
            end -= 1
        found[item] = (0, "\n".join(first_lines[number:end]) + "\n")
    for line in first_lines:
        row = _ROW_RE.match(line)
        if row and _family(row.group(1))[0] in _BOUND_RES:
            found.setdefault(row.group(1), (0, line + "\n"))
    for line in second_lines:
        row = _ROW_RE.match(line)
        if row and _family(row.group(1))[0] in ACCEPTANCE_PREFIXES:
            item = row.group(1)
            if item in found:
                raise ManifestError(f"{item} has two definition rows")
            found[item] = (1, line + "\n")
    _require_complete(first, second, found)
    return found


def _require_complete(first: str, second: str, found: dict[str, tuple[int, str]]) -> None:
    numbers: dict[str, set[int]] = {}
    for item in found:
        family, number = _family(item)
        numbers.setdefault(family, set()).add(number)
    problems: list[str] = []
    for family, bound_re in _BOUND_RES.items():
        bounds = bound_re.findall(first)
        if len(bounds) != 1:
            raise ManifestError(f"the id table does not state the range of {family} exactly once")
        expected = set(range(1, int(bounds[0]) + 1))
        have = numbers.get(family, set())
        width = "R{:02d}" if family == "R" else family + "-{:02d}"
        problems += [f"{width.format(n)} has no definition" for n in sorted(expected - have)]
        problems += [f"{width.format(n)} is outside the stated range" for n in sorted(have - expected)]
    for family in ACCEPTANCE_PREFIXES:
        have = numbers.get(family, set())
        if not have:
            problems.append(f"no {family} definition")
            continue
        for number in range(1, max(have)):
            item = f"{family}-{number:02d}"
            if number not in have and item not in ACCEPTANCE_GAPS:
                problems.append(f"{item} has no definition")
    # A row removed from the end of a family is still referred to elsewhere.
    for item in sorted(set(re.findall(rf"(?<![A-Za-z0-9-]){_ACCEPTANCE}(?![A-Za-z0-9])", first + second))):
        family, number = _family(item)
        if item not in ACCEPTANCE_GAPS and number not in numbers.get(family, set()):
            problems.append(f"{item} is referred to and has no definition")
    if problems:
        raise ManifestError("; ".join(dict.fromkeys(problems)))


def _sort_key(item: str) -> tuple:
    family, number = _family(item)
    order = ("AM", "D", "R", "N", *ACCEPTANCE_PREFIXES)
    return order.index(family), number, item


def pinned_files(bodies: tuple[bytes, bytes], names: tuple[str, str]) -> list[dict[str, object]]:
    return [{"name": name, "sha256": sha256(raw), "bytes": len(raw)} for name, raw in zip(names, bodies)]


def pinned_clauses(bodies: tuple[bytes, bytes], names: tuple[str, str]) -> list[dict[str, str]]:
    found = definitions(text_of(bodies[0]), text_of(bodies[1]))
    return [
        {"id": item, "file": names[found[item][0]], "sha256": sha256(found[item][1].encode("utf-8"))}
        for item in sorted(found, key=_sort_key)
    ]


def _keys(value: object, keys: tuple[str, ...], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ManifestError(f"{label} must have exactly the keys {', '.join(keys)}")
    return value


def _digest(value: object, label: str) -> None:
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value):
        raise ManifestError(f"{label} must be 64 lower-case hex digits")


def _utc(value: object, label: str) -> dt.datetime:
    try:
        # strptime alone also takes unpadded fields.
        if not isinstance(value, str) or not _UTC_RE.fullmatch(value):
            raise ValueError
        return dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ManifestError(f"{label} must be a UTC time YYYY-MM-DDTHH:MM:SSZ") from None


def check_review(value: object, plan2_version: str) -> None:
    review = _keys(value, ("level", "reviewer", "record_sha256", "frozen_at_utc", "reviewed_at_utc"), "review")
    if review["level"] not in (SELF, INDEPENDENT, WAIVED):
        raise ManifestError("review.level must be self, independent or waived")
    _digest(review["record_sha256"], "review.record_sha256")
    frozen = _utc(review["frozen_at_utc"], "review.frozen_at_utc")
    if review["level"] == WAIVED:
        if plan2_version != WAIVED_ONLY_FOR:
            raise ManifestError(f"review.level waived is valid for {WAIVED_ONLY_FOR} only")
        if review["reviewer"] is not None or review["reviewed_at_utc"] is not None:
            raise ManifestError("a waived review has no reviewer and no review time")
        return
    if type(review["reviewer"]) is not int or review["reviewer"] <= 0:
        raise ManifestError("review.reviewer must be a numeric account id")
    reviewed = _utc(review["reviewed_at_utc"], "review.reviewed_at_utc")
    if reviewed < frozen:
        raise ManifestError("review.reviewed_at_utc is before the freeze")
    if review["level"] == SELF:
        if review["reviewer"] != OWNER_ID:
            raise ManifestError("a self review is by the owner")
    elif review["reviewer"] == OWNER_ID:
        raise ManifestError("an independent reviewer cannot be the owner")


def check_flagship_lines(value: object) -> None:
    if (
        not isinstance(value, list)
        or not all(type(line) is str and line in FLAGSHIP_LINES for line in value)
        or len(set(value)) != len(value)
    ):
        raise ManifestError(f"{OPTIONAL_KEY} must list distinct lines among {', '.join(sorted(FLAGSHIP_LINES))}")


def check_format(manifest: object) -> None:
    """Everything that can be checked without the two documents."""
    required = manifest
    if isinstance(manifest, dict) and OPTIONAL_KEY in manifest:
        check_flagship_lines(manifest[OPTIONAL_KEY])
        required = {key: value for key, value in manifest.items() if key != OPTIONAL_KEY}
    top = _keys(required, TOP_KEYS, "the manifest")
    if top["schema"] != SCHEMA:
        raise ManifestError("unknown schema")
    if not isinstance(top["plan2_version"], str) or not re.fullmatch(r"v[0-9]+(\.[0-9]+)+", top["plan2_version"]):
        raise ManifestError("plan2_version must look like v1.2.3")
    if top["v47_sha256"] != V47_SHA256:
        raise ManifestError("v47_sha256 differs from PLAN_SHA")
    files = top["files"]
    if not isinstance(files, list) or len(files) != 2:
        raise ManifestError("files must have exactly 2 entries")
    for entry in files:
        _keys(entry, ("name", "sha256", "bytes"), "files entry")
        _digest(entry["sha256"], "files.sha256")
        if not isinstance(entry["name"], str) or not re.fullmatch(r"[A-Za-z0-9._-]+", entry["name"]):
            raise ManifestError("files.name must be a plain file name")
        if type(entry["bytes"]) is not int or entry["bytes"] <= 0:
            raise ManifestError("files.bytes must be a positive integer")
    names = [entry["name"] for entry in files]
    if len(set(names)) != 2 or files[0]["sha256"] == files[1]["sha256"]:
        raise ManifestError("the two files must differ")
    clauses = top["clauses"]
    if not isinstance(clauses, list) or not clauses:
        raise ManifestError("clauses must be a non-empty list")
    seen: set[str] = set()
    for entry in clauses:
        _keys(entry, ("id", "file", "sha256"), "clauses entry")
        item = entry["id"]
        if not isinstance(item, str) or not re.fullmatch(ID_PATTERN, item):
            raise ManifestError("clauses.id is not a clause id")
        if item in seen:
            raise ManifestError(f"{item} appears twice in clauses")
        seen.add(item)
        if entry["file"] not in names:
            raise ManifestError(f"{item} names a file outside files")
        _digest(entry["sha256"], f"{item}.sha256")
    succession = _keys(top["succession"], ("effective_date_utc", "v47_sha256"), "succession")
    date = succession["effective_date_utc"]
    try:
        if not isinstance(date, str) or dt.date.fromisoformat(date).isoformat() != date:
            raise ValueError
    except ValueError:
        raise ManifestError("succession.effective_date_utc must be YYYY-MM-DD") from None
    if succession["v47_sha256"] != V47_SHA256:
        raise ManifestError("succession.v47_sha256 differs from PLAN_SHA")
    check_review(top["review"], top["plan2_version"])
    reviewed = top["review"]["reviewed_at_utc"]  # null for a waived review only
    if reviewed is not None and date < reviewed[:10]:
        raise ManifestError("succession.effective_date_utc is before the review date")


def check_bodies(manifest: dict, bodies: tuple[bytes, bytes]) -> None:
    """Recompute every digest from the two documents; any difference refuses."""
    names = tuple(entry["name"] for entry in manifest["files"])
    if manifest["files"] != pinned_files(bodies, names):
        raise ManifestError("files differ from the two documents")
    expected = {entry["id"]: entry for entry in pinned_clauses(bodies, names)}
    have = {entry["id"]: entry for entry in manifest["clauses"]}
    problems = [f"{item} is missing from clauses" for item in expected if item not in have]
    problems += [f"{item} is not defined in the documents" for item in have if item not in expected]
    problems += [f"{item} differs" for item in expected if item in have and have[item] != expected[item]]
    if problems:
        raise ManifestError("; ".join(problems))


def render(manifest: dict) -> str:
    return json.dumps(manifest, ensure_ascii=False, indent=2) + "\n"
