#!/usr/bin/env python3
"""Verifies Phase-2 merge-order state conservation (plan2:LC-04, plan2:D-65, plan2:D-91).

Checks that the repository's three coupled count groups — the management
operation catalog, the pinned SQL migration set, and `OCCURRENCE_TIME_COLUMNS` —
land on one of the four legal states (`S0`..`S3`), enforces the merge partial
order (phase-2 bind -> `0009` -> `0010`, and H-1/H-3 views after `0009`), and
emits a `draft_migrations_not_frozen` warning on stderr whenever
`PLAN2_MIGRATIONS_FROZEN` is `false` (or fails when `--require-frozen` is set).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path

BASE_MIGRATIONS = (
    "0001_runtime.sql",
    "0002_revoke_graph.sql",
    "0004_replay_worlds.sql",
    "0005_root_budget.sql",
    "0006_revoke_cleanup.sql",
    "0007_formal_parent_kind.sql",
    "0008_root_stage_plan.sql",
)
MIGRATION_0009 = "0009_memory_substrate.sql"
MIGRATION_0010 = "0010_model_routing.sql"

S0_CATALOG = (75, 61, 13, 1, 0, 32)
S1_CATALOG = (109, 91, 14, 3, 1, 48)

# Exact legal (catalog_counts, migration_files, migration_occurrence_time_columns) rows.
LEGAL_STATES: dict[str, tuple[tuple[int, int, int, int, int, int], tuple[str, ...], int]] = {
    "S0": (S0_CATALOG, BASE_MIGRATIONS, 21),
    "S1": (S1_CATALOG, BASE_MIGRATIONS, 21),
    "S2": (S1_CATALOG, BASE_MIGRATIONS + (MIGRATION_0009,), 34),
    "S3": (S1_CATALOG, BASE_MIGRATIONS + (MIGRATION_0009, MIGRATION_0010), 37),
}

H1_H3_VIEWS = frozenset(
    {
        "view.candidates.list",
        "view.candidates.pending",
        "view.candidate.diff",
        "view.releases.chain",
        "view.reports.list",
        "view.skills.list",
        "view.skills.search",
        "view.jobs.list",
        "view.budget.summary",
        "view.findings.list",
    }
)

# Pure helper modules allowed under crates/evo-engine/src/dispatch/views/ before 0009.
PRE_0009_VIEW_HELPERS = frozenset({"candidate_diff.rs"})

TEST_MODULE = re.compile(r"(\s*)(?:pub(?:\([a-z]+\))?\s+)?mod\s+\w+\s*\{")


class StateGuardError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ObservedState:
    catalog: tuple[int, int, int, int, int, int]
    frozen_migrations: tuple[str, ...]
    disk_migrations: tuple[str, ...]
    plan2_migrations_frozen: bool | None
    migration_occurrence_columns: int
    object_body_occurrence_columns: int
    wired_views: tuple[str, ...]


def strip_rust_comments_and_tests(text: str) -> str:
    """Blank `#[cfg(test)] mod` blocks and strip `//` and `/* */` comments outside strings."""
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
    body = "\n".join(lines)

    out: list[str] = []
    i = 0
    n = len(body)
    in_string = False
    block_depth = 0
    while i < n:
        ch = body[i]
        nxt = body[i + 1] if i + 1 < n else ""
        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
        elif in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(body[i + 1])
                i += 2
            elif ch == '"':
                in_string = False
                i += 1
            else:
                i += 1
        else:
            if ch == '"':
                in_string = True
                out.append(ch)
                i += 1
            elif ch == "/" and nxt == "/":
                while i < n and body[i] != "\n":
                    i += 1
            elif ch == "/" and nxt == "*":
                block_depth = 1
                i += 2
            else:
                out.append(ch)
                i += 1
    return "".join(out)


def extract_balanced(text: str, open_pos: int, open_ch: str, close_ch: str) -> tuple[str, int]:
    """Return content inside matching delimiters starting at open_pos, plus index after close_ch."""
    if text[open_pos] != open_ch:
        raise StateGuardError("parse_error", f"expected {open_ch!r} at offset {open_pos}")
    depth = 0
    in_string = False
    i = open_pos
    n = len(text)
    while i < n:
        ch = text[i]
        if in_string:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
                if depth == 0:
                    return text[open_pos + 1 : i], i + 1
        i += 1
    raise StateGuardError("parse_error", f"unclosed {open_ch!r} starting at offset {open_pos}")


def split_top_level(expr: str) -> list[str]:
    """Split comma-separated Rust items at top-level delimiter depth."""
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    in_string = False
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if in_string:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(expr[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
                buf.append(ch)
            elif ch in "([{":
                depth += 1
                buf.append(ch)
            elif ch in ")]}":
                depth -= 1
                buf.append(ch)
            elif ch == "," and depth == 0:
                token = "".join(buf).strip()
                if token:
                    items.append(token)
                buf = []
            else:
                buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def read_management_catalog(root: Path) -> tuple[int, int, int, int, int, int]:
    path = root / "crates/evo-core/src/management_registry.rs"
    if not path.is_file():
        raise StateGuardError("missing_file", f"missing {path}")
    src = strip_rust_comments_and_tests(path.read_text(encoding="utf-8"))
    match = re.search(r"pub\s+const\s+MANAGEMENT_CATALOG\s*:\s*&\[[^\]]+\]\s*=\s*&\[", src)
    if not match:
        raise StateGuardError("parse_error", "MANAGEMENT_CATALOG slice not found")
    array_body, _ = extract_balanced(src, match.end() - 1, "[", "]")
    entries = split_top_level(array_body)

    dispatch = formal = offline = health = 0
    families: set[tuple[str, int]] = set()
    for entry in entries:
        if entry.startswith("op!("):
            inner, _ = extract_balanced(entry, entry.index("("), "(", ")")
            args = split_top_level(inner)
            if len(args) < 3:
                raise StateGuardError("parse_error", f"malformed op! entry: {entry[:80]}")
            table_line = int(args[1])
            plane = args[2].split("::")[-1]
            families.add(("p1", table_line))
        elif entry.startswith("op2!("):
            inner, _ = extract_balanced(entry, entry.index("("), "(", ")")
            args = split_top_level(inner)
            if len(args) < 4:
                raise StateGuardError("parse_error", f"malformed op2! entry: {entry[:80]}")
            plan2_family = int(args[1])
            plane = args[3].split("::")[-1]
            families.add(("p2", plan2_family))
        else:
            raise StateGuardError("parse_error", f"unexpected MANAGEMENT_CATALOG entry: {entry[:80]}")

        if plane == "Dispatch":
            dispatch += 1
        elif plane == "FormalAuthority":
            formal += 1
        elif plane == "OfflineScript":
            offline += 1
        elif plane == "Health":
            health += 1
        else:
            raise StateGuardError("parse_error", f"unknown management plane: {plane!r}")

    observed = (len(entries), dispatch, formal, offline, health, len(families))

    # Cross-check compile-time const assertions whenever present.
    assert_map = {
        "REGISTERED_COUNT": observed[0],
        "DISPATCH_COUNT": observed[1],
        "FORMAL_COUNT": observed[2],
        "OFFLINE_COUNT": observed[3],
        "HEALTH_COUNT": observed[4],
        "FAMILY_COUNT": observed[5],
    }
    for const_name, actual in assert_map.items():
        for am in re.finditer(rf"assert!\(\s*{const_name}\s*==\s*(\d+)\b", src):
            if int(am.group(1)) != actual:
                raise StateGuardError(
                    "catalog_assert_mismatch",
                    f"{const_name} asserts {am.group(1)} but catalog has {actual}",
                )
    return observed


def read_migrations_state(root: Path) -> tuple[tuple[str, ...], tuple[str, ...], bool | None]:
    lib_path = root / "crates/evo-storage/src/lib.rs"
    mig_dir = root / "crates/evo-storage/migrations"
    if not lib_path.is_file():
        raise StateGuardError("missing_file", f"missing {lib_path}")
    if not mig_dir.is_dir():
        raise StateGuardError("missing_file", f"missing {mig_dir}")

    src = strip_rust_comments_and_tests(lib_path.read_text(encoding="utf-8"))
    frozen_match = re.search(r"pub\s+const\s+PLAN2_MIGRATIONS_FROZEN\s*:\s*bool\s*=\s*(true|false)\s*;", src)
    plan2_frozen: bool | None = None
    if frozen_match:
        plan2_frozen = frozen_match.group(1) == "true"

    arr_match = re.search(r"const\s+FROZEN_MIGRATIONS\s*:\s*[^=]+=\s*\[", src)
    if not arr_match:
        raise StateGuardError("parse_error", "FROZEN_MIGRATIONS array not found in evo-storage/src/lib.rs")
    arr_body, _ = extract_balanced(src, arr_match.end() - 1, "[", "]")
    frozen_names = tuple(re.findall(r'"(\d{4}_[a-z0-9_]+\.sql)"', arr_body))
    if not frozen_names:
        raise StateGuardError("parse_error", "no migration filenames parsed from FROZEN_MIGRATIONS")

    disk_names = tuple(sorted(p.name for p in mig_dir.glob("*.sql") if p.is_file()))
    return frozen_names, disk_names, plan2_frozen


def read_occurrence_time_columns(root: Path) -> tuple[int, int]:
    path = root / "crates/evo-storage/src/occurrence.rs"
    if not path.is_file():
        raise StateGuardError("missing_file", f"missing {path}")
    src = strip_rust_comments_and_tests(path.read_text(encoding="utf-8"))
    match = re.search(
        r"pub\s+const\s+OCCURRENCE_TIME_COLUMNS\s*:\s*&\[OccurrenceTimeColumn\]\s*=\s*&\[",
        src,
    )
    if not match:
        raise StateGuardError("parse_error", "OCCURRENCE_TIME_COLUMNS slice not found")
    arr_body, _ = extract_balanced(src, match.end() - 1, "[", "]")
    entries = split_top_level(arr_body)

    migration_entries = 0
    object_body_entries = 0
    for entry in entries:
        # Repository rule: the 21 -> 34 -> 37 progression counts migration table
        # columns plus MANAGEMENT_JOB_V2_SCHEMA's `$.finished_at`; additional
        # Phase-2 object-body `body_with(...)` entries are counted separately and
        # are only permitted once migration 0009 is present.
        if entry.startswith("body_with(") and "$.finished_at" not in entry:
            object_body_entries += 1
        else:
            migration_entries += 1
    return migration_entries, object_body_entries


_STRING_LITERAL_RE = re.compile(r'"([^"\\]*)"')


def _parse_is_view_wired_literals(param_name: str, fn_body: str) -> tuple[str, ...]:
    """Require `is_view_wired` body to be `false` or pure literal `matches!(param, "a" | ...)`."""
    body = fn_body.strip()
    if body == "false":
        return ()

    prefix_match = re.match(r"^matches!\s*\(", body)
    if not prefix_match:
        raise StateGuardError(
            "unsupported_is_view_wired_shape",
            "is_view_wired body must be `false` or pure string-literal `matches!(param, ...)`",
        )
    inner, end_pos = extract_balanced(body, prefix_match.end() - 1, "(", ")")
    if body[end_pos:].strip():
        raise StateGuardError(
            "unsupported_is_view_wired_shape",
            "is_view_wired body contains trailing tokens outside `matches!(...)`",
        )
    parts = split_top_level(inner)
    if len(parts) != 2:
        raise StateGuardError(
            "unsupported_is_view_wired_shape",
            "is_view_wired `matches!` must take exactly (param, pattern) without guards",
        )
    scrutinee, pattern = parts[0].strip(), parts[1].strip()
    if scrutinee != param_name:
        raise StateGuardError(
            "unsupported_is_view_wired_shape",
            f"is_view_wired `matches!` must match parameter {param_name!r}, got {scrutinee!r}",
        )
    if pattern.startswith("|"):
        pattern = pattern[1:].strip()
    if not pattern:
        raise StateGuardError(
            "unsupported_is_view_wired_shape",
            "is_view_wired `matches!` pattern is empty",
        )
    literals: list[str] = []
    for arm in pattern.split("|"):
        token = arm.strip()
        m = _STRING_LITERAL_RE.fullmatch(token)
        if not m:
            raise StateGuardError(
                "unsupported_is_view_wired_shape",
                f"is_view_wired `matches!` arm must be a plain string literal, got {token!r}",
            )
        literals.append(m.group(1))
    return tuple(literals)


def detect_wired_h1_h3_views(root: Path) -> tuple[str, ...]:
    wired: set[str] = set()
    views_dir = root / "crates/evo-engine/src/dispatch/views"
    if views_dir.is_dir():
        for rs_file in sorted(views_dir.glob("*.rs")):
            if rs_file.name not in PRE_0009_VIEW_HELPERS:
                wired.add(f"module:{rs_file.stem}")

    views_rs = root / "crates/evo-engine/src/dispatch/views.rs"
    if views_rs.is_file():
        src = strip_rust_comments_and_tests(views_rs.read_text(encoding="utf-8"))
        fn_match = re.search(
            r"fn\s+is_view_wired\s*\(\s*(\w+)\s*:\s*&str\s*\)\s*->\s*bool\s*\{",
            src,
        )
        if not fn_match:
            raise StateGuardError(
                "unsupported_is_view_wired_shape",
                "is_view_wired(param: &str) -> bool not found in dispatch/views.rs",
            )
        param_name = fn_match.group(1)
        fn_body, _ = extract_balanced(src, fn_match.end() - 1, "{", "}")
        for lit in _parse_is_view_wired_literals(param_name, fn_body):
            if lit in H1_H3_VIEWS:
                wired.add(lit)
    return tuple(sorted(wired))


def inspect_repo(root: Path) -> ObservedState:
    catalog = read_management_catalog(root)
    frozen_migrations, disk_migrations, plan2_frozen = read_migrations_state(root)
    mig_occ, body_occ = read_occurrence_time_columns(root)
    wired = detect_wired_h1_h3_views(root)
    return ObservedState(
        catalog=catalog,
        frozen_migrations=frozen_migrations,
        disk_migrations=disk_migrations,
        plan2_migrations_frozen=plan2_frozen,
        migration_occurrence_columns=mig_occ,
        object_body_occurrence_columns=body_occ,
        wired_views=wired,
    )


def validate_state(observed: ObservedState) -> str:
    has_0009 = MIGRATION_0009 in observed.frozen_migrations or MIGRATION_0009 in observed.disk_migrations
    has_0010 = MIGRATION_0010 in observed.frozen_migrations or MIGRATION_0010 in observed.disk_migrations

    # 1. Partial order: 0010 may never land before 0009.
    if has_0010 and not has_0009:
        raise StateGuardError(
            "out_of_order_0010_before_0009",
            "migration 0010 cannot appear before migration 0009",
        )

    # 2. Partial order: 0009 (or 0010) may never land before Phase-2 bind PR.
    if (has_0009 or has_0010) and observed.catalog == S0_CATALOG:
        raise StateGuardError(
            "out_of_order_0009_before_phase2_bind",
            "migration 0009/0010 cannot appear while management catalog is still at S0 (75/61/13/1/0/32)",
        )

    # 3. Partial order: H-1/H-3 views wiring may never land before 0009.
    if observed.wired_views and not has_0009:
        raise StateGuardError(
            "out_of_order_views_before_0009",
            f"H-1/H-3 view wiring ({', '.join(observed.wired_views)}) cannot appear before migration 0009",
        )

    # 4. Repository rule: Phase-2 object-body occurrence entries may never land before 0009.
    if observed.object_body_occurrence_columns > 0 and not has_0009:
        raise StateGuardError(
            "out_of_order_object_body_time_before_0009",
            "Phase-2 object-body occurrence time entries cannot appear before migration 0009",
        )

    # 5. Pinned FROZEN_MIGRATIONS must match crates/evo-storage/migrations/*.sql exactly.
    if observed.frozen_migrations != observed.disk_migrations:
        raise StateGuardError(
            "migration_set_mismatch",
            f"FROZEN_MIGRATIONS ({observed.frozen_migrations}) differs from disk ({observed.disk_migrations})",
        )

    # 5b. Once 0009/0010 exist, PLAN2_MIGRATIONS_FROZEN must be declared explicitly.
    if (has_0009 or has_0010) and observed.plan2_migrations_frozen is None:
        raise StateGuardError(
            "missing_plan2_migrations_frozen",
            "PLAN2_MIGRATIONS_FROZEN must be declared once migration 0009 or 0010 is present",
        )

    # 6. Must match exactly one of S0..S3.
    triple = (
        observed.catalog,
        observed.frozen_migrations,
        observed.migration_occurrence_columns,
    )
    for state_name, expected in LEGAL_STATES.items():
        if triple == expected:
            return state_name

    catalog_str = "/".join(str(x) for x in observed.catalog)
    raise StateGuardError(
        "illegal_lc04_state",
        f"observed (catalog={catalog_str}, migrations={len(observed.frozen_migrations)}, "
        f"occurrence_time_columns={observed.migration_occurrence_columns}) does not match any legal S0..S3 row; "
        "when adding a table, occurrence-time column, management command, or migration, "
        "add the corresponding row to LEGAL_STATES in the same PR",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument(
        "--require-frozen",
        action="store_true",
        help="fail non-zero when PLAN2_MIGRATIONS_FROZEN is false (release gate)",
    )
    args = parser.parse_args(argv)

    try:
        observed = inspect_repo(args.repo_root.resolve())
        state_name = validate_state(observed)
    except StateGuardError as err:
        print(f"LC04_STATE_ERROR {err}", file=sys.stderr)
        return 1

    if observed.plan2_migrations_frozen is False:
        print(json.dumps({"warning": "draft_migrations_not_frozen"}, separators=(",", ":")), file=sys.stderr)
        if args.require_frozen:
            print("LC04_STATE_ERROR draft_migrations_not_frozen: PLAN2_MIGRATIONS_FROZEN is false", file=sys.stderr)
            return 1

    catalog_str = "/".join(str(x) for x in observed.catalog)
    frozen_label = (
        "absent"
        if observed.plan2_migrations_frozen is None
        else ("true" if observed.plan2_migrations_frozen else "false")
    )
    print(
        f"LC04_STATE_OK state={state_name} catalog={catalog_str} "
        f"migrations={len(observed.frozen_migrations)} "
        f"occurrence_time_columns={observed.migration_occurrence_columns} "
        f"object_body_time_columns={observed.object_body_occurrence_columns} "
        f"plan2_migrations_frozen={frozen_label}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
