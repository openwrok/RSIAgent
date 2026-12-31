#!/usr/bin/env python3
"""Unit and fixture tests for scripts/check_lc04_state.py (plan2:LC-04, plan2:D-65, plan2:D-91)."""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import check_lc04_state

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT = REPO_ROOT / "scripts" / "check_lc04_state.py"

BASE_MIGRATIONS = (
    "0001_runtime.sql",
    "0002_revoke_graph.sql",
    "0004_replay_worlds.sql",
    "0005_root_budget.sql",
    "0006_revoke_cleanup.sql",
    "0007_formal_parent_kind.sql",
    "0008_root_stage_plan.sql",
)
M_0009 = "0009_memory_substrate.sql"
M_0010 = "0010_model_routing.sql"


def make_catalog_rs(phase2_bound: bool, *, extra_dispatch: int = 0) -> str:
    lines = ["pub const MANAGEMENT_CATALOG: &[ManagementOperation] = &["]
    # 32 phase-1 families: 61 Dispatch + 13 FormalAuthority + 1 OfflineScript = 75
    counts = [("Dispatch", 61 + extra_dispatch), ("FormalAuthority", 13), ("OfflineScript", 1)]
    idx = 0
    for plane, count in counts:
        for i in range(count):
            table_line = 815 + (idx % 32)
            lines.append(
                f'    op!("p1.op_{idx}", {table_line}, {plane}, Admin, PaidPolicy::Never, AsyncJob, "clause"),'
            )
            idx += 1
    if phase2_bound:
        # 16 phase-2 families: 30 Dispatch + 1 FormalAuthority + 2 OfflineScript + 1 Health = 34
        p2_counts = [("Dispatch", 30), ("FormalAuthority", 1), ("OfflineScript", 2), ("Health", 1)]
        p2_idx = 0
        for plane, count in p2_counts:
            for _ in range(count):
                fam = (p2_idx % 16) + 1
                lines.append(
                    f'    op2!("p2.op_{p2_idx}", {fam}, "AM-16", {plane}, Admin, AsyncJob),'
                )
                p2_idx += 1
    lines.append("];")
    total = (109 if phase2_bound else 75) + extra_dispatch
    dispatch = (91 if phase2_bound else 61) + extra_dispatch
    formal = 14 if phase2_bound else 13
    offline = 3 if phase2_bound else 1
    health = 1 if phase2_bound else 0
    families = 48 if phase2_bound else 32
    lines.extend(
        [
            f'const _: () = assert!(REGISTERED_COUNT == {total}, "count");',
            f'const _: () = assert!(DISPATCH_COUNT == {dispatch}, "dispatch");',
            f'const _: () = assert!(FORMAL_COUNT == {formal}, "formal");',
            f'const _: () = assert!(OFFLINE_COUNT == {offline}, "offline");',
            f'const _: () = assert!(HEALTH_COUNT == {health}, "health");',
            f'const _: () = assert!(FAMILY_COUNT == {families}, "families");',
        ]
    )
    return "\n".join(lines) + "\n"


def make_storage_lib_rs(migrations: tuple[str, ...], frozen: bool | None) -> str:
    lines = []
    if frozen is not None:
        val = "true" if frozen else "false"
        lines.append(f"pub const PLAN2_MIGRATIONS_FROZEN: bool = {val};")
    lines.append("pub fn schema_digests() -> BTreeMap<String, String> {")
    lines.append(f"    const FROZEN_MIGRATIONS: [(&str, &[u8]); {len(migrations)}] = [")
    for name in migrations:
        lines.append(f'        ("{name}", include_bytes!("../migrations/{name}")),')
    lines.append("    ];")
    lines.append("    BTreeMap::new()")
    lines.append("}")
    return "\n".join(lines) + "\n"


def make_occurrence_rs(count: int, *, extra_object_bodies: int = 0) -> str:
    lines = ["pub const OCCURRENCE_TIME_COLUMNS: &[OccurrenceTimeColumn] = &["]
    # First 21 baseline entries
    base = min(count, 21)
    for i in range(base):
        lines.append(f'    column("t{i}", "created_at", false),')
    # Next 13 entries from migration 0009 (12 column_millis + 1 finished_at)
    if count > 21:
        m9 = min(count - 21, 12)
        for i in range(m9):
            lines.append(f'    column_millis("memory_t{i}", "created_at_ms", false),')
        if count >= 34:
            lines.append(
                '    body_with("job", crate::MANAGEMENT_JOB_V2_SCHEMA, "$.finished_at", OccurrenceFormat::UnixSeconds, true),'
            )
    # Next 3 entries from migration 0010
    if count > 34:
        for i in range(count - 34):
            lines.append(f'    column_millis("model_routing_t{i}", "created_at_ms", false),')
    for i in range(extra_object_bodies):
        lines.append(
            f'    body_with("artifact", crate::views::EXTRA_SCHEMA_{i}, "$.created_at_ms", OccurrenceFormat::UnixMillis, false),'
        )
    lines.append("];")
    return "\n".join(lines) + "\n"


def make_views_rs(wired_views: tuple[str, ...] = ()) -> str:
    if not wired_views:
        return (
            "pub(super) const OPERATIONS: [&str; 13] = [\n"
            '    "view.jobs.list",\n'
            '    "view.findings.list",\n'
            "];\n"
            "pub fn is_view_wired(_operation: &str) -> bool {\n"
            "    false\n"
            "}\n"
        )
    arms = " | ".join(f'"{v}"' for v in wired_views)
    return (
        "pub fn is_view_wired(operation: &str) -> bool {\n"
        f"    matches!(operation, {arms})\n"
        "}\n"
    )


def build_tree(
    root: Path,
    *,
    phase2_bound: bool,
    migrations: tuple[str, ...],
    occurrence_count: int,
    frozen: bool | None = False,
    wired_views: tuple[str, ...] = (),
    extra_view_submodules: tuple[str, ...] = (),
    disk_migrations: tuple[str, ...] | None = None,
    extra_dispatch: int = 0,
    extra_object_bodies: int = 0,
) -> Path:
    (root / "crates/evo-core/src").mkdir(parents=True, exist_ok=True)
    (root / "crates/evo-storage/src").mkdir(parents=True, exist_ok=True)
    (root / "crates/evo-storage/migrations").mkdir(parents=True, exist_ok=True)
    (root / "crates/evo-engine/src/dispatch/views").mkdir(parents=True, exist_ok=True)

    (root / "crates/evo-core/src/management_registry.rs").write_text(
        make_catalog_rs(phase2_bound, extra_dispatch=extra_dispatch), encoding="utf-8"
    )
    (root / "crates/evo-storage/src/lib.rs").write_text(
        make_storage_lib_rs(migrations, frozen), encoding="utf-8"
    )
    (root / "crates/evo-storage/src/occurrence.rs").write_text(
        make_occurrence_rs(occurrence_count, extra_object_bodies=extra_object_bodies),
        encoding="utf-8",
    )
    (root / "crates/evo-engine/src/dispatch/views.rs").write_text(
        make_views_rs(wired_views), encoding="utf-8"
    )
    # Pure candidate_diff helper is allowed before 0009 (pure function, not a wired view).
    (root / "crates/evo-engine/src/dispatch/views/candidate_diff.rs").write_text(
        "// pure diff helper\n", encoding="utf-8"
    )
    for mod_name in extra_view_submodules:
        (root / "crates/evo-engine/src/dispatch/views" / f"{mod_name}.rs").write_text(
            "// wired view module\n", encoding="utf-8"
        )
    for mig in (migrations if disk_migrations is None else disk_migrations):
        (root / "crates/evo-storage/migrations" / mig).write_text("-- sql\n", encoding="utf-8")
    return root


def run_checker(root: Path, *extra_args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), "--repo-root", str(root), *extra_args],
        capture_output=True,
        text=True,
        check=False,
    )


class Lc04StateGuardTests(unittest.TestCase):
    def test_current_repository_is_legal_s3_and_matches_source_frozen_flag(self) -> None:
        lib_src = (REPO_ROOT / "crates/evo-storage/src/lib.rs").read_text(encoding="utf-8")
        frozen_match = re.search(
            r"pub\s+const\s+PLAN2_MIGRATIONS_FROZEN\s*:\s*bool\s*=\s*(true|false)\s*;",
            lib_src,
        )
        self.assertIsNotNone(frozen_match, "PLAN2_MIGRATIONS_FROZEN constant missing")
        expected_frozen = frozen_match.group(1) == "true"

        res = run_checker(REPO_ROOT)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("LC04_STATE_OK", res.stdout)
        self.assertIn("state=S3", res.stdout)
        self.assertIn("catalog=109/91/14/3/1/48", res.stdout)
        self.assertIn("migrations=9", res.stdout)
        self.assertIn("occurrence_time_columns=37", res.stdout)

        strict = run_checker(REPO_ROOT, "--require-frozen")
        if expected_frozen:
            self.assertIn("plan2_migrations_frozen=true", res.stdout)
            self.assertEqual(res.stderr, "")
            self.assertEqual(strict.returncode, 0, strict.stdout + strict.stderr)
            self.assertEqual(strict.stderr, "")
        else:
            self.assertIn("plan2_migrations_frozen=false", res.stdout)
            self.assertIn('{"warning":"draft_migrations_not_frozen"}', res.stderr)
            self.assertNotEqual(strict.returncode, 0)
            self.assertIn("draft_migrations_not_frozen", strict.stderr)

    def test_guard_constants_pin_exact_h1_h3_views_pre_0009_helpers_and_legal_states(self) -> None:
        self.assertEqual(
            check_lc04_state.H1_H3_VIEWS,
            frozenset(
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
            ),
        )
        self.assertEqual(
            check_lc04_state.PRE_0009_VIEW_HELPERS,
            frozenset({"candidate_diff.rs"}),
        )
        self.assertEqual(set(check_lc04_state.LEGAL_STATES.keys()), {"S0", "S1", "S2", "S3"})
        self.assertEqual(len(check_lc04_state.LEGAL_STATES), 4)

    def test_accepts_every_legal_state_s0_through_s3(self) -> None:
        cases = [
            ("S0", False, BASE_MIGRATIONS, 21, None, ()),
            ("S1", True, BASE_MIGRATIONS, 21, None, ()),
            ("S2", True, BASE_MIGRATIONS + (M_0009,), 34, True, ("view.jobs.list",)),
            (
                "S3",
                True,
                BASE_MIGRATIONS + (M_0009, M_0010),
                37,
                True,
                ("view.jobs.list", "view.findings.list"),
            ),
        ]
        for expected_state, bound, migs, occ, frozen, wired in cases:
            with self.subTest(state=expected_state), tempfile.TemporaryDirectory() as tmp:
                tree = build_tree(
                    Path(tmp),
                    phase2_bound=bound,
                    migrations=migs,
                    occurrence_count=occ,
                    frozen=frozen,
                    wired_views=wired,
                )
                res = run_checker(tree, "--require-frozen")
                self.assertEqual(res.returncode, 0, f"{expected_state}: {res.stdout} {res.stderr}")
                self.assertIn(f"state={expected_state}", res.stdout)
                self.assertEqual(res.stderr, "", f"{expected_state} should emit no draft warning")

    def test_s3_allows_phase2_object_body_occurrence_entries_after_0009(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = build_tree(
                Path(tmp),
                phase2_bound=True,
                migrations=BASE_MIGRATIONS + (M_0009, M_0010),
                occurrence_count=37,
                frozen=False,
                wired_views=("view.findings.list",),
                extra_object_bodies=1,
            )
            res = run_checker(tree)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("state=S3", res.stdout)
            self.assertIn("object_body_time_columns=1", res.stdout)
            warn = json.loads(res.stderr.strip().splitlines()[-1])
            self.assertEqual(warn, {"warning": "draft_migrations_not_frozen"})

    def test_rejects_0010_before_0009(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = build_tree(
                Path(tmp),
                phase2_bound=True,
                migrations=BASE_MIGRATIONS + (M_0010,),
                occurrence_count=24,
                frozen=False,
            )
            res = run_checker(tree)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("out_of_order_0010_before_0009", res.stderr)

    def test_rejects_0009_before_phase2_bind(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = build_tree(
                Path(tmp),
                phase2_bound=False,
                migrations=BASE_MIGRATIONS + (M_0009,),
                occurrence_count=34,
                frozen=False,
            )
            res = run_checker(tree)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("out_of_order_0009_before_phase2_bind", res.stderr)

    def test_rejects_h1_and_h3_views_wired_before_0009(self) -> None:
        cases = [
            (f"is_view_wired:{name}", {"wired_views": (name,)})
            for name in sorted(check_lc04_state.H1_H3_VIEWS)
        ] + [
            ("h1_view_submodule", {"extra_view_submodules": ("jobs_budget",)}),
            ("h3_view_submodule", {"extra_view_submodules": ("findings",)}),
        ]
        for label, kwargs in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tree = build_tree(
                    Path(tmp),
                    phase2_bound=True,
                    migrations=BASE_MIGRATIONS,
                    occurrence_count=21,
                    frozen=None,
                    **kwargs,
                )
                res = run_checker(tree)
                self.assertNotEqual(res.returncode, 0, f"{label} must be rejected")
                self.assertIn("out_of_order_views_before_0009", res.stderr)

    def test_rejects_non_literal_is_view_wired_shapes_such_as_starts_with_and_alias_list(self) -> None:
        bad_bodies = [
            (
                "starts_with",
                'pub fn is_view_wired(operation: &str) -> bool {\n    operation.starts_with("view.")\n}\n',
            ),
            (
                "alias_list",
                'const ALIAS: &[&str] = &["view.jobs.list"];\n'
                "pub fn is_view_wired(operation: &str) -> bool {\n    ALIAS.contains(&operation)\n}\n",
            ),
            (
                "match_guard",
                'pub fn is_view_wired(operation: &str) -> bool {\n    matches!(operation, x if x.starts_with("view."))\n}\n',
            ),
            (
                "const_true",
                "pub fn is_view_wired(_operation: &str) -> bool {\n    true\n}\n",
            ),
        ]
        for label, views_src in bad_bodies:
            with self.subTest(shape=label), tempfile.TemporaryDirectory() as tmp:
                tree = build_tree(
                    Path(tmp),
                    phase2_bound=True,
                    migrations=BASE_MIGRATIONS,
                    occurrence_count=21,
                    frozen=None,
                )
                (tree / "crates/evo-engine/src/dispatch/views.rs").write_text(
                    views_src, encoding="utf-8"
                )
                res = run_checker(tree)
                self.assertNotEqual(res.returncode, 0, f"{label} must be rejected")
                self.assertIn("unsupported_is_view_wired_shape", res.stderr)

    def test_cfg_test_blocks_are_stripped_before_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = build_tree(
                Path(tmp),
                phase2_bound=True,
                migrations=BASE_MIGRATIONS + (M_0009, M_0010),
                occurrence_count=37,
                frozen=True,
            )
            reg = tree / "crates/evo-core/src/management_registry.rs"
            reg.write_text(
                reg.read_text(encoding="utf-8")
                + "\n#[cfg(test)]\nmod tests {\n    const _: () = assert!(REGISTERED_COUNT == 999);\n}\n",
                encoding="utf-8",
            )
            res = run_checker(tree)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("state=S3", res.stdout)

    def test_rejects_illegal_count_combinations_and_migration_drift(self) -> None:
        bad_cases = [
            (
                "drifted_catalog",
                dict(phase2_bound=True, migrations=BASE_MIGRATIONS + (M_0009, M_0010), occurrence_count=37, extra_dispatch=1),
                "illegal_lc04_state",
            ),
            (
                "s2_wrong_occurrence_count",
                dict(phase2_bound=True, migrations=BASE_MIGRATIONS + (M_0009,), occurrence_count=33),
                "illegal_lc04_state",
            ),
            (
                "s3_wrong_occurrence_count",
                dict(phase2_bound=True, migrations=BASE_MIGRATIONS + (M_0009, M_0010), occurrence_count=36),
                "illegal_lc04_state",
            ),
            (
                "disk_migrations_mismatch",
                dict(
                    phase2_bound=True,
                    migrations=BASE_MIGRATIONS + (M_0009,),
                    disk_migrations=BASE_MIGRATIONS + (M_0009, M_0010),
                    occurrence_count=34,
                ),
                "migration_set_mismatch",
            ),
            (
                "object_body_time_before_0009",
                dict(
                    phase2_bound=True,
                    migrations=BASE_MIGRATIONS,
                    occurrence_count=21,
                    frozen=None,
                    extra_object_bodies=1,
                ),
                "out_of_order_object_body_time_before_0009",
            ),
            (
                "missing_plan2_migrations_frozen_flag",
                dict(
                    phase2_bound=True,
                    migrations=BASE_MIGRATIONS + (M_0009,),
                    occurrence_count=34,
                    frozen=None,
                ),
                "missing_plan2_migrations_frozen",
            ),
        ]
        for label, kwargs, expected_code in bad_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                tree = build_tree(Path(tmp), **kwargs)
                res = run_checker(tree)
                self.assertNotEqual(res.returncode, 0, f"{label} must fail")
                self.assertIn(expected_code, res.stderr)
                if expected_code == "illegal_lc04_state":
                    self.assertIn("LEGAL_STATES", res.stderr)

    def test_rejects_catalog_const_assert_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tree = build_tree(
                Path(tmp),
                phase2_bound=True,
                migrations=BASE_MIGRATIONS + (M_0009, M_0010),
                occurrence_count=37,
                frozen=True,
            )
            reg = tree / "crates/evo-core/src/management_registry.rs"
            reg.write_text(
                reg.read_text(encoding="utf-8").replace(
                    "REGISTERED_COUNT == 109", "REGISTERED_COUNT == 108", 1
                ),
                encoding="utf-8",
            )
            res = run_checker(tree)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("catalog_assert_mismatch", res.stderr)


if __name__ == "__main__":
    unittest.main()
