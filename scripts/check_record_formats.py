#!/usr/bin/env python3
"""Keeps governance/record-formats.toml in step with the code (plan2:D-81, plan2:D-90).

A format named in production source has landed. A landed `stored` format must be
registered in four places: the revocation cleanup list, the dependency list, a
capacity bound and the restore script; its `occurrence_time` must agree with
OCCURRENCE_TIME_COLUMNS. A format the register does not name yet is only listed
as pending. A stored format the source names while nothing writes or reads it may
carry `named_only`, which lists every line that mentions it: a mention in one of
the four places, or any other added or removed one, fails. `--forbid-named-only`
fails while any format carries it. A quoted `rsia.*.vN` name that is neither a format nor listed under
`not_a_format` or `not_a_format_added` fails, so a new stored format cannot go
unregistered. `not_a_format` is the frozen list of older names; a later name goes to
`not_a_format_added` with a reason and a plan2 anchor.

The inventories are generated: each is a pattern over source files, and every
function or item with a matching line must be listed with its number of matching
lines. `--list` prints what the source holds now. Test modules are not read.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path

REGISTER = "governance/record-formats.toml"
SOURCES = ("crates/*/src/**/*.rs", "apps/*/src/**/*.rs", "scripts/*.py")
SELF = "scripts/check_record_formats.py"
CLEANUP = "crates/evo-storage/src/lifecycle.rs"
DEPENDENCY = "crates/evo-engine/src/formal_authority.rs"
CAPACITY_COUNT = "crates/evo-storage/src/capacity.rs"
OCCURRENCE = "crates/evo-storage/src/occurrence.rs"
RESTORE = "scripts/restore_backup.py"

CLASSES = ("stored", "digest_input", "nested")
CLEANUPS = ("redact", "keep_metadata", "redact_fields")
KEYS = {"schema", "kind", "class", "owner", "capacity", "counted_as", "cleanup", "fields", "occurrence_time", "named_only"}
# The names older than the register: their number and the SHA-256 of them, sorted, one a line.
BASELINE_COUNT = 378
BASELINE_SHA256 = "2ac66289eaf1351c180185892c23e2291cf3abf2cfa1b94f29d77c0ddadc822b"
ADDED_KEYS = ("name", "reason", "anchor")
NAMED_KEYS = ("reason", "anchor", "pattern", "sites")
ANCHOR = re.compile(r"plan2:[A-Z][A-Z0-9]*-[0-9]+")
UNITS = {"ms": "UnixMillis", "s": "UnixSeconds"}
# The serving identity places (plan2:D-113): 1-16 come from the search, the rest from reading.
SERVING_PLACES = 19

SCHEMA = re.compile(r"""(?<=["'])rsia\.[a-z0-9_]+(?:\.[a-z0-9_]+)*\.v[0-9]+(?=\\?["'])""")
CONSTANT = re.compile(r'\bconst\s+([A-Z0-9_]+)\s*:\s*&(?:\'static\s+)?str\s*=\s*"(rsia\.[^"]+)"')
ITEM = re.compile(
    r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:(?:async|const|unsafe)\s+)*fn\s+(\w+)"
    r"|^(?:pub(?:\([^)]*\))?\s+)?(struct|enum|impl|trait|const|static|type)\b(?:<[^>]*>)?\s*(\w+)"
    r"|^(?:async )?(?:def|class) (\w+)"
)
TEST_MODULE = re.compile(r"(\s*)(?:pub(?:\([a-z]+\))?\s+)?mod\s+\w+\s*\{")
TIME_ENTRY = re.compile(
    r"\bbody(_with)?\(\s*\"[a-z_]+\",\s*([\w:\".]+),\s*\"\$\.([\w.]+)\",?"
    r"(?:\s*OccurrenceFormat::(\w+),)?"
)


class Refused(Exception):
    pass


def without_tests(text: str) -> str:
    """Blank the `#[cfg(test)] mod` blocks, keeping line numbers (rustfmt layout)."""
    lines = text.split("\n")
    at = 0
    while at < len(lines):
        if lines[at].strip() == "#[cfg(test)]":
            start = at + 1
            while start < len(lines) and lines[start].strip().startswith("#["):
                start += 1
            opened = TEST_MODULE.match(lines[start]) if start < len(lines) else None
            if opened:
                closing = opened[1] + "}"
                end = next((n for n in range(start + 1, len(lines)) if lines[n] == closing), None)
                if end is not None:
                    lines[at : end + 1] = [""] * (end + 1 - at)
                    at = end
        at += 1
    return "\n".join(lines)


def is_test_file(path: str) -> bool:
    """A file that is itself a test module or a Python unit test (`tests/` trees are kept)."""
    name = Path(path).name
    if name.endswith(".py"):
        return name.startswith("test_")
    return "/src/" in path and (name == "tests.rs" or name.endswith("_tests.rs"))


class Tree:
    def __init__(self, root: Path) -> None:
        self.root = root
        self._files: dict[str, str] = {}

    def paths(self, patterns) -> list[str]:
        found = set()
        for pattern in patterns:
            found |= {p.relative_to(self.root).as_posix() for p in self.root.glob(pattern) if p.is_file()}
        return sorted(p for p in found if p != SELF and not is_test_file(p))

    def text(self, path: str) -> str:
        if path not in self._files:
            try:
                raw = (self.root / path).read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as error:
                raise Refused(f"cannot read {path}: {error}") from error
            self._files[path] = without_tests(raw) if path.endswith(".rs") else raw
        return self._files[path]


def region(text: str, start: str, end: str, path: str) -> str:
    """The text from `start` up to the next `end`; both must be there."""
    begin = text.find(start)
    stop = text.find(end, begin + len(start)) if begin >= 0 else -1
    if begin < 0 or stop < 0:
        raise Refused(f"{path}: cannot find the part from {start!r} to {end!r}")
    return text[begin:stop]


def names(text: str, schema: str, constants: dict[str, set[str]]) -> bool:
    """Whether the text names the schema, as a literal or through a constant."""
    if any(f"{quote}{schema}{quote}" in text for quote in "\"'"):
        return True
    return any(
        re.search(rf"(?<![A-Za-z0-9_]){name}(?![A-Za-z0-9_])", text)
        for name, values in constants.items()
        if values == {schema}
    )


def check_shape(formats: list[dict]) -> list[str]:
    problems = []
    seen = Counter(f.get("schema") for f in formats)
    problems += [f"[[format]] ({REGISTER}) {schema}: listed {count} times" for schema, count in seen.items() if count > 1]
    for f in formats:
        schema = f.get("schema", "<no schema>")
        if set(f) - KEYS:
            problems.append(f"{schema}: unknown keys {sorted(set(f) - KEYS)}")
        if f.get("class") not in CLASSES:
            problems.append(f"{schema}: class must be one of {', '.join(CLASSES)}")
        elif f["class"] == "nested":
            owners = f.get("owner")
            if not owners:
                problems.append(f"{schema}: a nested format names registered owners (owner list is empty in {REGISTER})")
            else:
                missing_owners = [o for o in owners if o not in seen]
                if missing_owners:
                    problems.append(
                        f"{schema}: a nested format names registered owners"
                        f" (missing from [[format]] in {REGISTER}: {', '.join(str(o) for o in missing_owners)})"
                    )
        elif f["class"] == "stored":
            missing = [k for k in ("kind", "capacity", "cleanup", "occurrence_time") if k not in f]
            if missing:
                problems.append(f"{schema}: [[format]] ({REGISTER}) missing {', '.join(missing)}")
            if f.get("cleanup") not in CLEANUPS:
                problems.append(f"{schema}: cleanup must be one of {', '.join(CLEANUPS)}")
            if (f.get("cleanup") == "redact_fields") != bool(f.get("fields")):
                problems.append(f"{schema}: fields goes with cleanup = redact_fields, and only with it")
    return problems


def check_not_a_format(register: dict) -> tuple[list[str], set[str]]:
    """The frozen list, the later names with their reasons, and every name of both."""
    baseline = register.get("not_a_format", [])
    added = register.get("not_a_format_added", [])
    problems = []
    digest = hashlib.sha256("\n".join(sorted(baseline)).encode()).hexdigest()
    if len(baseline) != BASELINE_COUNT or digest != BASELINE_SHA256:
        dups = sorted(n for n, c in Counter(baseline).items() if c > 1)
        detail = f"got {len(baseline)}" + (f", duplicates {dups}" if dups else "")
        problems.append(
            f"not_a_format is frozen at {BASELINE_COUNT} names in {REGISTER} and now differs ({detail});"
            " add a later name as [[not_a_format_added]] with a reason and a plan2 anchor"
        )
    names_added: Counter[str] = Counter()
    for entry in added:
        name = entry.get("name")
        label = f"not_a_format_added {name or '<no name>'}"
        if set(entry) - set(ADDED_KEYS):
            problems.append(f"{label}: unknown keys {sorted(set(entry) - set(ADDED_KEYS))}")
        filled = {k: isinstance(entry.get(k), str) and entry[k].strip() != "" for k in ADDED_KEYS}
        if not filled["name"]:
            problems.append(f"{label}: needs a name")
        else:
            names_added[name] += 1
        if not filled["reason"]:
            problems.append(f"{label}: needs a reason")
        if not filled["anchor"] or not ANCHOR.fullmatch(entry["anchor"]):
            problems.append(f"{label}: needs an anchor such as plan2:D-81")
    problems += [f"not_a_format_added {n}: listed {c} times" for n, c in names_added.items() if c > 1]
    problems += [f"not_a_format_added {n}: already in the baseline" for n in sorted(set(names_added) & set(baseline))]
    return problems, set(baseline) | set(names_added)


def occurrence_entries(tree: Tree, constants) -> list[tuple[str, str, str]]:
    """(schema, field, format) of every object body time column."""
    path = OCCURRENCE
    table = region(tree.text(path), "OCCURRENCE_TIME_COLUMNS: &[", "\n];", path)
    found = []
    for match in TIME_ENTRY.finditer(table):
        token = match[2]
        if token.startswith('"'):
            schemas = {token.strip('"')}
        else:
            schemas = constants.get(token.rsplit("::", 1)[-1], set())
        unit = match[4] if match[1] else "UnixSeconds"
        found += [(schema, match[3], unit or "") for schema in schemas]
    return found


def check_stored(tree: Tree, f: dict, constants, times) -> list[str]:
    schema = f["schema"]
    problems = []
    if not f.get("kind"):
        problems.append(f"{schema}: kind is not filled in")

    cleanup = region(tree.text(CLEANUP), "async fn cleanup_node_content(", "if !redact && !preserve", CLEANUP)
    keep = region(cleanup, "let preserve = match", "let redact = match", CLEANUP)
    # The redaction arms are a function of their own, which the memory cleanup asks too.
    clear = cleanup[cleanup.find("let redact = match") :]
    clear += region(tree.text(CLEANUP), "fn redacts_content(", "\n}\n", CLEANUP)
    wanted = {"redact": clear, "keep_metadata": keep, "redact_fields": cleanup}[f["cleanup"]]
    if not names(wanted, schema, constants):
        problems.append(f"{schema}: not in the {f['cleanup']} part of the revocation cleanup list ({CLEANUP})")

    supported = region(tree.text(DEPENDENCY), "fn supported_node_schema(", "\n}\n", DEPENDENCY)
    if not names(supported, schema, constants):
        problems.append(f"{schema}: not in the dependency list ({DEPENDENCY} supported_node_schema)")

    capacity = f["capacity"]
    if not capacity:
        problems.append(f"{schema}: capacity is not filled in (a bound's name, or none)")
    elif capacity != "none":
        bounds = tree.paths(("crates/*/src/**/*capacity*.rs", "crates/*/src/**/memory/**/*.rs"))
        if not any(f'"{capacity}"' in tree.text(p) for p in bounds):
            problems.append(
                f"{schema}: no capacity bound is named {capacity!r}"
                f" (checked capacity bound lists: {', '.join(bounds) or 'none'})"
            )
    counted = f.get("counted_as")
    if counted and not names(tree.text(CAPACITY_COUNT), counted, constants):
        problems.append(f"{schema}: the count of {capacity} does not count {counted} ({CAPACITY_COUNT})")

    if not names(tree.text(RESTORE), schema, constants):
        problems.append(f"{schema}: not in the restore list ({RESTORE})")

    declared = f["occurrence_time"]
    held = sorted((field, unit) for name, field, unit in times if name == schema)
    if declared == "none":
        if held:
            problems.append(
                f"{schema}: occurrence_time is none but OCCURRENCE_TIME_COLUMNS ({OCCURRENCE}) registers {held}"
            )
    else:
        field, _, unit = declared.partition(":")
        if not field or unit not in UNITS:
            problems.append(f"{schema}: occurrence_time must be none, <field>:ms or <field>:s")
        elif held != [(field, UNITS[unit])]:
            problems.append(
                f"{schema}: occurrence_time {declared} missing from or mismatched in"
                f" OCCURRENCE_TIME_COLUMNS ({OCCURRENCE}); registers {held}"
            )
    return problems


def check_named_only(tree: Tree, f: dict, literals, constants) -> list[str]:
    """A stored format the source names but nothing writes or reads yet."""
    schema, entry = f["schema"], f["named_only"]
    if f["class"] != "stored" or not isinstance(entry, dict):
        return [f"{schema}: named_only is a table and goes only with class = stored"]
    problems = []
    if set(entry) - set(NAMED_KEYS):
        problems.append(f"{schema}: named_only has unknown keys {sorted(set(entry) - set(NAMED_KEYS))}")
    if not str(entry.get("reason", "")).strip():
        problems.append(f"{schema}: named_only needs a reason")
    if not ANCHOR.fullmatch(str(entry.get("anchor", ""))):
        problems.append(f"{schema}: named_only needs an anchor such as plan2:D-81")
    if schema not in literals:
        return problems + [f"{schema}: named_only, but nothing in the source names it; it is pending, remove named_only"]
    pattern_text = str(entry.get("pattern", ""))
    pattern = re.compile(pattern_text)
    needles = [f'"{schema}"'] + [n for n, values in constants.items() if values == {schema}]
    unmatched = [n for n in needles if not pattern_text or not pattern.search(n)]
    if unmatched:
        return problems + [
            f"{schema}: the named_only pattern must match the name and each constant that holds it"
            f" (missing {', '.join(unmatched)})"
        ]
    found = sites(tree, {"id": schema, "pattern": entry["pattern"], "files": SOURCES})
    listed = entry.get("sites", {})
    places = {CLEANUP, OCCURRENCE, RESTORE, CAPACITY_COUNT}
    landed = " it has landed: remove named_only and complete the four registrations in the same change (plan2:D-81)"
    for site in sorted(set(found) | set(listed)):
        if site.partition("::")[0] in places or site == f"{DEPENDENCY}::supported_node_schema":
            problems.append(f"{schema}: named only, yet named in the registration place {site};" + landed)
        elif found.get(site, 0) != listed.get(site, 0):
            actual, expected_count = found.get(site, 0), listed.get(site, 0)
            if expected_count == 0:
                detail = f"missing from [format.named_only.sites] in {REGISTER}"
            elif actual == 0:
                detail = f"listed in [format.named_only.sites] ({REGISTER}) but missing from source"
            else:
                detail = f"count mismatch with [format.named_only.sites] in {REGISTER}"
            problems.append(
                f"{schema}: named only, yet {site} has {actual} matching lines, {expected_count} listed"
                f" ({detail}); if this change writes or reads the format," + landed
            )
    return problems


def sites(tree: Tree, inventory: dict) -> dict[str, int]:
    """`path::item` -> number of matching lines."""
    pattern = re.compile(inventory["pattern"])
    found: Counter[str] = Counter()
    paths = tree.paths(inventory["files"])
    if not paths:
        raise Refused(f"inventory {inventory['id']}: no file matches {inventory['files']}")
    for path in paths:
        item = "top"
        for line in tree.text(path).split("\n"):
            opened = ITEM.match(line)
            if opened:
                item = opened[1] or opened[4] or f"{opened[2]} {opened[3]}"
            if pattern.search(line):
                found[f"{path}::{item}"] += 1
    return dict(found)


def check_inventories(tree: Tree, register: dict) -> list[str]:
    problems = []
    for inventory in register.get("inventory", []):
        found = sites(tree, inventory)
        listed = inventory.get("sites", {})
        for site in sorted(set(found) | set(listed)):
            actual, expected_count = found.get(site, 0), listed.get(site, 0)
            if actual != expected_count:
                if expected_count == 0:
                    detail = f"missing from inventory {inventory['id']} in {REGISTER}"
                elif actual == 0:
                    detail = f"listed in inventory {inventory['id']} ({REGISTER}) but missing from source"
                else:
                    detail = f"count mismatch in inventory {inventory['id']} ({REGISTER})"
                problems.append(
                    f"inventory {inventory['id']}: {site} has {actual} matching lines,"
                    f" {expected_count} listed ({detail})"
                )
    return problems


def check_serving_places(tree: Tree, register: dict) -> list[str]:
    places = register.get("serving_place", [])
    expected = set(range(1, SERVING_PLACES + 1))
    counts: Counter[int] = Counter()
    unexpected: list[object] = []
    for p in places:
        n = p.get("n")
        if type(n) is int and n in expected:
            counts[n] += 1
        else:
            unexpected.append(n)
    missing = sorted(expected - set(counts))
    duplicate = sorted(n for n, c in counts.items() if c > 1)
    if missing or duplicate or unexpected:
        details = []
        if missing:
            details.append(f"missing {missing}")
        if duplicate:
            details.append(f"duplicate {duplicate}")
        if unexpected:
            details.append(f"unexpected {unexpected}")
        return [
            f"serving_place ({REGISTER}): the {SERVING_PLACES} places must be listed once each,"
            f" numbered from 1 ({'; '.join(details)})"
        ]
    text = tree.text(DEPENDENCY)
    return [
        f"serving_place {p['n']}: {DEPENDENCY} has no function {p.get('fn')!r}"
        for p in places
        if not re.search(rf"\bfn {re.escape(str(p.get('fn')))}\b", text)
    ]


def check(root: Path) -> tuple[list[str], dict[str, list[str]]]:
    tree = Tree(root)
    register = tomllib.loads(tree.text(REGISTER))
    formats = register.get("format", [])
    problems = check_shape(formats)
    status: dict[str, list[str]] = {"landed": [], "pending": []}
    if problems or not formats:
        return problems or [f"{REGISTER}: no format is listed"], status

    literals: dict[str, set[str]] = {}
    constants: dict[str, set[str]] = {}
    for path in tree.paths(SOURCES):
        for schema in SCHEMA.findall(tree.text(path)):
            literals.setdefault(schema, set()).add(path)
        for name, schema in CONSTANT.findall(tree.text(path)):
            constants.setdefault(name, set()).add(schema)

    registered = {f["schema"] for f in formats}
    found, others = check_not_a_format(register)
    problems += found
    baseline_set = set(register.get("not_a_format", []))
    for s in sorted(registered & others):
        where = "not_a_format" if s in baseline_set else "not_a_format_added"
        problems.append(f"{s}: both a format and listed under {where} ({REGISTER})")
    for schema in sorted(set(literals) - registered - others):
        problems.append(
            f"{schema}: named in {sorted(literals[schema])[0]} but missing from {REGISTER}"
            f" ([[format]], not_a_format, or [[not_a_format_added]]);"
            f" add a [[format]] to {REGISTER}, or if nothing stores it,"
            " a [[not_a_format_added]] with a reason and a plan2 anchor"
        )

    times = occurrence_entries(tree, constants)
    for f in formats:
        landed = f["schema"] in literals
        if "named_only" in f:
            status.setdefault("named_only", []).append(f["schema"])
            problems += check_named_only(tree, f, literals, constants)
            continue
        status["landed" if landed else "pending"].append(f["schema"])
        if landed and f["class"] == "stored":
            problems += check_stored(tree, f, constants, times)
    problems += check_inventories(tree, register)
    problems += check_serving_places(tree, register)
    return problems, status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    parser.add_argument("--list", action="store_true", help="print the inventory sites the source holds")
    parser.add_argument("--forbid-named-only", action="store_true", help="fail if any format carries named_only")
    args = parser.parse_args(argv)
    try:
        if args.list:
            tree = Tree(args.repo_root)
            for inventory in tomllib.loads(tree.text(REGISTER)).get("inventory", []):
                print(f"# {inventory['id']}")
                for site, count in sorted(sites(tree, inventory).items()):
                    print(f'"{site}" = {count}')
            return 0
        problems, status = check(args.repo_root)
    except (Refused, tomllib.TOMLDecodeError, re.error, KeyError, TypeError) as error:
        print(f"record formats: {error}", file=sys.stderr)
        return 1
    if args.forbid_named_only:
        problems += [f"{s}: still named only, and --forbid-named-only is set" for s in status.get("named_only", [])]
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        return 1
    places = tomllib.loads((args.repo_root / REGISTER).read_text(encoding="utf-8"))["serving_place"]
    for place in sorted(places, key=lambda p: p["n"]):
        if place["n"] > 16:
            print(f"serving identity place {place['n']}, found by reading: {place['fn']}")
    print(f"record formats ok: {len(status['landed'])} in the source, {len(status['pending'])} pending,"
          f" named only: {', '.join(status.get('named_only', [])) or 'none'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
