"""Unit tests for scripts/check_non_goals.py (plan2:D-61, plan2:A2-19, plan2:A3-08, plan2:A4-10)."""
from __future__ import annotations

import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

import check_non_goals as ng

ROOT = Path(__file__).resolve().parents[1]

FIXTURE_FILES = (
    "Cargo.lock",
    ".github/workflows/ci.yml",
    "crates/evo-core/src/improver.rs",
    "crates/evo-core/src/strategy.rs",
    "crates/evo-core/src/optimization.rs",
    "crates/evo-core/src/model_protocol.rs",
    "crates/evo-core/src/evaluation.rs",
    "crates/evo-core/src/routing.rs",
    "crates/evo-core/src/management_registry.rs",
    "crates/evo-engine/src/executor.rs",
    "crates/evo-engine/src/hosts.rs",
    "crates/evo-engine/src/memory_extract/lines.rs",
    "crates/evo-engine/src/service.rs",
    "crates/evo-engine/src/stage_router.rs",
    "crates/evo-engine/src/dispatch.rs",
    "crates/evo-engine/src/release_store.rs",
    "crates/evo-engine/src/monitoring.rs",
    "crates/evo-http/src/lib.rs",
    "crates/evo-http/src/identities.rs",
    "crates/evo-mcp/src/lib.rs",
    "crates/evo-storage/src/lib.rs",
    "crates/evo-storage/migrations/0005_root_budget.sql",
    "crates/evo-storage/migrations/0009_memory_substrate.sql",
    "crates/evo-bridge/src/findings.rs",
    "apps/rsia/src/main.rs",
    "reports/support-scope.json",
    "reports/experiments/meta/README.md",
    "docs/phase2/norms/n6-control-plane/schemas/model-routing-policy.v1.schema.json",
    "docs/phase2/norms/n7-views-findings/findings-kinds.json",
)


def make_fixture_repo(dest: Path) -> Path:
    for rel in FIXTURE_FILES:
        src = ROOT / rel
        dst = dest / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
    return dest


class CheckNonGoalsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="rsia-non-goals-test-")
        self.addCleanup(self.tmp.cleanup)
        self.repo = make_fixture_repo(Path(self.tmp.name))

    def run_cli(self, *args: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = ng.main(list(args))
        return code, out.getvalue(), err.getvalue()

    def item(self, report: dict, item_id: str) -> dict:
        for entry in report["items"]:
            if entry["id"] == item_id:
                return entry
        raise KeyError(item_id)

    def test_real_repo_passes_for_rsia_v2_0_memory(self) -> None:
        code, stdout, stderr = self.run_cli(
            "--repo-root", str(ROOT), "--release-tag", "rsia-v2.0-memory", "--json"
        )
        self.assertEqual(code, 0, f"stdout={stdout}\nstderr={stderr}")
        report = json.loads(stdout)
        self.assertEqual(report["schema_version"], "rsia.non_goals_check.v1")
        self.assertEqual(report["release_tag"], "rsia-v2.0-memory")
        self.assertTrue(report["overall_ok"])
        ids = [entry["id"] for entry in report["items"]]
        self.assertEqual(ids, [f"N-{i:02d}" for i in range(1, 20)])
        self.assertEqual(self.item(report, "N-16")["status"], "withdrawn")
        self.assertEqual(self.item(report, "N-18")["status"], "deferred")
        for entry in report["items"]:
            if entry["id"] not in ("N-16", "N-18"):
                self.assertEqual(entry["status"], "pass", entry)

    def test_deferred_invariant_is_enforced_strictly(self) -> None:
        # Only N-18 on rsia-v2.0-memory may ever be deferred.
        base_items = [
            {"id": f"N-{i:02d}", "status": "pass", "detail": "ok"}
            for i in range(1, 20)
        ]
        base_items[15]["status"] = "withdrawn"
        base_items[17]["status"] = "deferred"
        self.assertTrue(ng.validate_report_items(base_items, "rsia-v2.0-memory")[0])
        self.assertFalse(ng.validate_report_items(base_items, "rsia-v2.1-evolved")[0])
        self.assertFalse(ng.validate_report_items(base_items, "rsia-v2.2")[0])

        bad_other = [dict(x) for x in base_items]
        bad_other[0]["status"] = "deferred"
        self.assertFalse(ng.validate_report_items(bad_other, "rsia-v2.0-memory")[0])

        bad_n16 = [dict(x) for x in base_items]
        bad_n16[15]["status"] = "pass"
        self.assertFalse(ng.validate_report_items(bad_n16, "rsia-v2.0-memory")[0])

    def test_n01_rejects_extra_mechanism_class_or_elastic_policy_field(self) -> None:
        p = self.repo / "crates/evo-core/src/improver.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(
            orig.replace(
                '"exploration_policy" => Ok(()),',
                '"exploration_policy" | "generation_strategy" => Ok(()),',
                1,
            ),
            encoding="utf-8",
        )
        rep = ng.evaluate_repo(self.repo, "rsia-v2.0-memory")
        self.assertEqual(self.item(rep, "N-01")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        s = self.repo / "crates/evo-core/src/strategy.rs"
        s_orig = s.read_text(encoding="utf-8")
        s.write_text(
            s_orig.replace(
                "pub fairness_wait_rounds: u8,",
                "pub fairness_wait_rounds: u8,\n    pub extra_knob: u8,",
                1,
            ),
            encoding="utf-8",
        )
        rep2 = ng.evaluate_repo(self.repo, "rsia-v2.0-memory")
        self.assertEqual(self.item(rep2, "N-01")["status"], "fail")

    def test_n02_rejects_enabled_code_execution_or_wasm_crate(self) -> None:
        p = self.repo / "crates/evo-engine/src/executor.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(orig.replace('"disabled"', '"enabled"', 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-02")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        lock = self.repo / "Cargo.lock"
        lock.write_text(lock.read_text(encoding="utf-8") + '\n[[package]]\nname = "wasmtime"\nversion = "1.0.0"\n', encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-02")["status"], "fail")

    def test_n03_allows_propose_improver_but_rejects_other_variants_or_adopted_hs05(self) -> None:
        p = self.repo / "crates/evo-core/src/optimization.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(orig.replace("Consolidate,\n}", "Consolidate,\n    ProposeImprover,\n}", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-03")["status"], "pass")

        p.write_text(orig.replace("Consolidate,\n}", "Consolidate,\n    BlindSelect,\n}", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-03")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        ss_path = self.repo / "reports/support-scope.json"
        ss = json.loads(ss_path.read_text(encoding="utf-8"))
        for entry in ss["traceability"]["hs_borrowings"]:
            if entry.get("id") == "HS05":
                entry["adoption"] = "adopted"
        ss_path.write_text(json.dumps(ss), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-03")["status"], "fail")

    def test_n04_enforces_whitelisted_store_openers_max_one_and_root_budgets_migration(self) -> None:
        # Positive: real fixture has Store::open and Store::open_for_restore_scrub with max_connections(1).
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "pass")

        p = self.repo / "crates/evo-storage/src/lib.rs"
        orig = p.read_text(encoding="utf-8")

        # Negative 1: raising max_connections or omitting immediate max_connections(1) in Store::open fails.
        p.write_text(orig.replace(".max_connections(1)", ".max_connections(4)", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        # Negative 2: raising max_connections or inserting another chained call before max_connections(1)
        # in Store::open_for_restore_scrub fails.
        scrub_idx = orig.index("pub async fn open_for_restore_scrub")
        mut_scrub_max = orig[:scrub_idx] + orig[scrub_idx:].replace(".max_connections(1)", ".max_connections(2)", 1)
        p.write_text(mut_scrub_max, encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

        mut_scrub_order = orig[:scrub_idx] + orig[scrub_idx:].replace(
            "SqlitePoolOptions::new()\n            .max_connections(1)",
            "SqlitePoolOptions::new()\n            .min_connections(1)\n            .max_connections(1)",
            1,
        )
        self.assertNotEqual(mut_scrub_order, orig)
        p.write_text(mut_scrub_order, encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

        # Negative 3 (too few): missing SqlitePoolOptions::new() in either Store::open or Store::open_for_restore_scrub fails.
        open_idx = orig.index("pub async fn open(")
        mut_missing_open = orig[:open_idx] + orig[open_idx:].replace("SqlitePoolOptions::new()", "other_pool()", 1)
        p.write_text(mut_missing_open, encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

        mut_missing_scrub = orig[:scrub_idx] + orig[scrub_idx:].replace("SqlitePoolOptions::new()", "other_pool()", 1)
        p.write_text(mut_missing_scrub, encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

        # Negative 4 (too many inside a whitelisted opener): duplicate SqlitePoolOptions::new().max_connections(1) fails.
        dup_stmt = "let _dup = SqlitePoolOptions::new().max_connections(1);\n        let pool = SqlitePoolOptions::new()"
        mut_dup_open = orig[:open_idx] + orig[open_idx:].replace("let pool = SqlitePoolOptions::new()", dup_stmt, 1)
        p.write_text(mut_dup_open, encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

        mut_dup_scrub = orig[:scrub_idx] + orig[scrub_idx:].replace("let pool = SqlitePoolOptions::new()", dup_stmt, 1)
        p.write_text(mut_dup_scrub, encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

        # Negative 5 (unwhitelisted function): extra impl Store method, free fn named open_for_restore_scrub,
        # or opener in another crate file all fail even with .max_connections(1).
        for label, extra in (
            (
                "extra_impl_store_method",
                "\nimpl Store { pub async fn open_extra(o: SqliteConnectOptions) { let _ = SqlitePoolOptions::new().max_connections(1).connect_lazy_with(o); } }\n",
            ),
            (
                "free_fn_same_name_outside_impl_store",
                "\nasync fn open_for_restore_scrub(o: SqliteConnectOptions) { let _ = SqlitePoolOptions::new().max_connections(1).connect_lazy_with(o); }\n",
            ),
        ):
            with self.subTest(unwhitelisted=label):
                p.write_text(orig + extra, encoding="utf-8")
                self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        svc = self.repo / "crates/evo-engine/src/service.rs"
        svc_orig = svc.read_text(encoding="utf-8")
        for snippet in (
            '\nasync fn second_pool() { let _ = SqlitePool::connect("sqlite://extra.db").await; }\n',
            '\nasync fn second_pool_opts(o: SqliteConnectOptions) { let _ = SqlitePool::connect_with(o).await; }\n',
            '\nasync fn extra_opts_pool(o: SqliteConnectOptions) { let _ = SqlitePoolOptions::new().max_connections(1).connect_lazy_with(o); }\n',
        ):
            with self.subTest(snippet=snippet.strip()):
                svc.write_text(svc_orig + snippet, encoding="utf-8")
                self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")
        svc.write_text(svc_orig, encoding="utf-8")

        mig = self.repo / "crates/evo-storage/migrations/0011_relax.sql"
        mig.write_text("ALTER TABLE root_budgets ADD COLUMN extra INTEGER;\n", encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-04")["status"], "fail")

    def test_n05_rejects_goal_dependent_skill_projection(self) -> None:
        p = self.repo / "crates/evo-engine/src/service.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(
            orig.replace(
                "async fn projection_skills(&self, snapshot: &RunApplicationSnapshot) -> Result<Vec<Skill>> {",
                "async fn projection_skills(&self, snapshot: &RunApplicationSnapshot, goal: &str) -> Result<Vec<Skill>> {",
                1,
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-05")["status"], "fail")

    def test_n06_rejects_extra_model_protocol_variant(self) -> None:
        p = self.repo / "crates/evo-core/src/model_protocol.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(
            orig.replace(
                "ChatCompletionsNonstreamV1,\n}",
                "ChatCompletionsNonstreamV1,\n    AnthropicMessagesV1,\n}",
                1,
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-06")["status"], "fail")

    def test_n07_rejects_nonempty_verified_benefit_or_relaxed_attached_status(self) -> None:
        p = self.repo / "crates/evo-engine/src/service.rs"
        orig = p.read_text(encoding="utf-8")

        # Positive cases: SQL/text string literals mentioning column names (including raw
        # multiline strings) and code pinning attached_status to "not_claimed" must pass.
        positive_snippets = (
            (
                "sql_string_column_names",
                '\nconst Q: &str = "SELECT json_object(\'attached_status\',attached_status,\'verified_benefit\',verified_benefit) FROM t";\n',
            ),
            (
                "raw_multiline_sql_string",
                '\nconst Q2: &str = r#"\nSELECT \'attached_status\',attached_status\nFROM t WHERE attached_status = \'claimed\'\n"#;\n',
            ),
            (
                "line_continued_sql_string",
                '\nconst Q3: &str = "SELECT \\\n \'attached_status\',attached_status,\'id\' FROM t";\n',
            ),
            (
                "code_assign_not_claimed",
                '\nfn keep_not_claimed(r: &mut Receipt) { r.attached_status = "not_claimed".into(); let _ = Receipt { attached_status: "not_claimed".to_string() }; }\n',
            ),
        )
        for label, snippet in positive_snippets:
            with self.subTest(positive=label):
                p.write_text(orig + snippet, encoding="utf-8")
                self.assertEqual(
                    self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-07")["status"],
                    "pass",
                )
        p.write_text(orig, encoding="utf-8")

        # Negative cases: actual Rust code mutating, initializing, assigning, or shorthanding
        # verified_benefit or attached_status must fail.
        for label, mutated in (
            (
                "nonempty_init",
                orig.replace("verified_benefit: Vec::new(),", 'verified_benefit: vec!["s1".into()],', 1),
            ),
            (
                "method_push",
                orig + '\nfn mut_vb(r: &mut Receipt) { r.verified_benefit.push("s1".into()); }\n',
            ),
            (
                "direct_assign",
                orig + '\nfn assign_vb(r: &mut Receipt) { r.verified_benefit = vec!["s1".into()]; }\n',
            ),
            (
                "field_shorthand_only",
                orig + "\nfn shorthand_vb(v: Vec<String>) -> R { let verified_benefit = v; R { verified_benefit } }\n",
            ),
            (
                "field_shorthand_mixed",
                orig + "\nfn shorthand_vb2(v: Vec<String>) -> R { let verified_benefit = v; R { a: 1, verified_benefit, b: 2 } }\n",
            ),
            (
                "attached_shorthand_only",
                orig + "\nfn shorthand_as(v: String) -> R { let attached_status = v; R { attached_status } }\n",
            ),
            (
                "attached_shorthand_mixed",
                orig + "\nfn shorthand_as2(v: String) -> R { let attached_status = v; R { a: 1, attached_status, b: 2 } }\n",
            ),
            (
                "attached_init_claimed",
                orig + '\nfn init_as() -> R { R { attached_status: "claimed".into() } }\n',
            ),
            (
                "attached_assign_claimed",
                orig + '\nfn assign_as(r: &mut R) { r.attached_status = "claimed".into(); }\n',
            ),
            (
                "attached_assign_var",
                orig + "\nfn assign_as_var(r: &mut R, status: String) { r.attached_status = status; }\n",
            ),
        ):
            with self.subTest(case=label):
                p.write_text(mutated, encoding="utf-8")
                self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-07")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        m = self.repo / "crates/evo-storage/migrations/0009_memory_substrate.sql"
        m_orig = m.read_text(encoding="utf-8")
        m.write_text(m_orig.replace("CHECK(attached_status = 'not_claimed')", "CHECK(attached_status IN ('not_claimed', 'attached'))", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-07")["status"], "fail")

    def test_rust_comment_and_string_stripping_edge_cases(self) -> None:
        # 1. Block comments containing apostrophes or unmatched quotes must NEVER swallow
        #    following code, while nested block comments are fully stripped.
        p = self.repo / "crates/evo-engine/src/service.rs"
        orig = p.read_text(encoding="utf-8")

        comment_positive_snippets = (
            (
                "nested_block_comment_with_quotes_and_forbidden_code",
                '\n/* outer /* inner "quote \' r.attached_status = "claimed".into(); */ still_comment r.attached_status = "claimed".into(); */\n',
            ),
            (
                "string_containing_block_comment_opener",
                '\nconst S: &str = "/* not a comment attached_status: claimed";\n',
            ),
            (
                "char_double_quote_literal_with_benign_string",
                '\nfn q() -> char { let c: char = \'"\'; let _ = "attached_status: claimed"; c }\n',
            ),
            (
                "raw_string_with_odd_quotes_only",
                '\nconst RAW_ODD: &str = r#"odd " quote attached_status: claimed"#;\n',
            ),
            (
                "lifetime_and_ident_preceding_lookbehind",
                '\nfn life<\'r>(x: &\'r str) -> &\'r str { let foo_r = 1; let _ = foo_r; x }\n',
            ),
        )
        for label, snippet in comment_positive_snippets:
            with self.subTest(positive=label):
                p.write_text(orig + snippet, encoding="utf-8")
                self.assertEqual(
                    self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-07")["status"],
                    "pass",
                )
        p.write_text(orig, encoding="utf-8")

        comment_negative_snippets = (
            (
                "block_comment_unclosed_double_quote_before_violation",
                '\n/* "unclosed quote in comment */ fn leak1(r: &mut R) { r.attached_status = "claimed".into(); }\n',
            ),
            (
                "block_comment_apostrophe_before_violation",
                '\n/* don\'t swallow */ fn leak2(r: &mut R) { r.attached_status = "claimed".into(); } /* \' */\n',
            ),
            (
                "line_comment_unclosed_double_quote_before_violation",
                '\n// "unclosed quote in line comment\nfn leak3(r: &mut R) { r.attached_status = "claimed".into(); }\n',
            ),
            (
                "char_double_quote_literal_before_violation",
                '\nfn leak4(r: &mut R) { let _q: char = \'"\'; r.attached_status = "claimed".into(); }\n',
            ),
            (
                "raw_string_odd_quotes_before_violation",
                '\nfn leak5(r: &mut R) { let _raw = r#"one " two """#; r.attached_status = "claimed".into(); }\n',
            ),
            (
                "ident_preceding_r_before_string_and_violation",
                '\nfn leak6<\'r>(r: &mut R, _s: &\'r str) { let bar_r = "ok"; let _ = bar_r; r.attached_status = "claimed".into(); }\n',
            ),
        )
        for label, snippet in comment_negative_snippets:
            with self.subTest(negative=label):
                p.write_text(orig + snippet, encoding="utf-8")
                self.assertEqual(
                    self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-07")["status"],
                    "fail",
                )
        p.write_text(orig, encoding="utf-8")

        # Direct unit checks on _strip_rust_comments and _strip_rust_string_literals.
        stripped_comment = ng._strip_rust_comments('/* "unclosed */ let x = "keep"; /* a /* "b */ c */ let y = 1;')
        self.assertIn('let x = "keep";', stripped_comment)
        self.assertIn("let y = 1;", stripped_comment)
        self.assertNotIn("unclosed", stripped_comment)
        self.assertNotIn("c */", stripped_comment)

        self.assertEqual(ng._strip_rust_string_literals('let q = \'"\'; let s = "hi";'), "let q = ''; let s = \"\";")
        self.assertEqual(ng._strip_rust_string_literals('let a = r#"odd " quote"#; let b = 1;'), 'let a = ""; let b = 1;')
        # Identifier ending in r/b/c immediately before raw/byte/c-string syntax must NOT
        # consume the identifier character as a literal prefix, while real prefixed literals strip.
        self.assertEqual(ng._strip_rust_string_literals('foo_r#"abc"#'), 'foo_r#""#')
        self.assertEqual(ng._strip_rust_string_literals('foo_b"abc"'), 'foo_b""')
        self.assertEqual(ng._strip_rust_string_literals("foo_b'x'"), "foo_b''")
        self.assertEqual(ng._strip_rust_string_literals('let a = r#"abc"#; let b = b"xyz";'), 'let a = ""; let b = "";')

    def test_n08_rejects_modified_bernstein_radius_or_range_r(self) -> None:
        p = self.repo / "crates/evo-core/src/evaluation.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(orig.replace("const RANGE_R: f64 = 2.0;", "const RANGE_R: f64 = 1.0;", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-08")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        p.write_text(orig.replace("7.0 * RANGE_R", "6.0 * RANGE_R", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-08")["status"], "fail")

    def test_n09_rejects_raised_http_or_mcp_body_limits(self) -> None:
        p = self.repo / "crates/evo-http/src/lib.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(orig.replace("64 * 1024", "128 * 1024", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-09")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        m = self.repo / "crates/evo-mcp/src/lib.rs"
        m.write_text(m.read_text(encoding="utf-8").replace("64 * 1024", "128 * 1024", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-09")["status"], "fail")

    def test_n10_rejects_nextest_or_ci_cache(self) -> None:
        ci = self.repo / ".github/workflows/ci.yml"
        ci.write_text(ci.read_text(encoding="utf-8") + "\n      - run: cargo nextest run\n", encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-10")["status"], "fail")

    def test_n11_rejects_non_tool_only_prepare_config(self) -> None:
        p = self.repo / "apps/rsia/src/main.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(orig.replace("capability_level: CapabilityLevel::ToolOnly,", "capability_level: CapabilityLevel::Full,", 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-11")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        hosts = self.repo / "crates/evo-engine/src/hosts.rs"
        hosts_orig = hosts.read_text(encoding="utf-8")
        hosts.write_text(
            hosts_orig.replace('let fs_read = BTreeSet::from(["fs_read".to_string()]);', 'let fs_read = BTreeSet::from(["shell".to_string()]);', 1),
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-11")["status"], "fail")
        hosts.write_text(
            hosts_orig.replace(
                "available: fs_read.clone(),\n            granted: fs_read,",
                'available: BTreeSet::from(["fs_read".to_string()]),\n            granted: extra_caps,',
                1,
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-11")["status"], "fail")
        hosts.write_text(
            hosts_orig.replace(
                "available: fs_read.clone(),\n            granted: fs_read,",
                'available: BTreeSet::from(["fs_read".to_string()]),\n            granted: dynamic_host_caps(),',
                1,
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-11")["status"], "fail")
        hosts.write_text(hosts_orig, encoding="utf-8")

    def test_n12_rejects_renamed_token_env_var(self) -> None:
        p = self.repo / "apps/rsia/src/main.rs"
        p.write_text(p.read_text(encoding="utf-8").replace("RSIA_MANAGEMENT_TOKEN", "RSIA_NEW_ADMIN_TOKEN"), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-12")["status"], "fail")

    def test_n13_rejects_production_skill_fts_calls(self) -> None:
        p = self.repo / "crates/evo-engine/src/service.rs"
        orig = p.read_text(encoding="utf-8")
        snippets = [
            '\nfn bad1(t: &mut Store) { let _ = t.replace_search_index(); }\n',
            '\nfn bad2(t: &mut Session) { let _ = Session::replace_search_index(t); }\n',
            '\nasync fn bad3(t: &mut Session, ctx: &Context) { let _ = t.search(ctx, "q").await; }\n',
            '\nasync fn bad4(t: &mut Session, ctx: &Context) { let _ = Session::search(t, ctx, "q").await; }\n',
            '\nasync fn bad5(t: &mut Session) { let _ = t.search(ctx(")"), "q").await; }\n',
            '\nasync fn bad6() { let _ = sqlx::query("INSERT INTO skill_fts(namespace,candidate_id,tokens) VALUES(?,?,?)"); }\n',
            '\nasync fn bad7() { let _ = sqlx::query("DELETE FROM skill_fts WHERE namespace=?"); }\n',
            '\nasync fn bad8() { let _ = sqlx::query("UPDATE skill_fts SET tokens=?"); }\n',
            '\nasync fn bad9() { let _ = sqlx::query("SELECT candidate_id FROM skill_fts WHERE skill_fts MATCH ?"); }\n',
        ]
        for snippet in snippets:
            with self.subTest(snippet=snippet.strip()):
                p.write_text(orig + snippet, encoding="utf-8")
                self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-13")["status"], "fail")
        p.write_text(orig, encoding="utf-8")

        st = self.repo / "crates/evo-storage/src/lib.rs"
        st_orig = st.read_text(encoding="utf-8")
        st.write_text(
            st_orig + '\nasync fn sneaky_fts() { let _ = sqlx::query("INSERT INTO skill_fts VALUES(1,2,3)"); }\n',
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-13")["status"], "fail")
        st.write_text(st_orig, encoding="utf-8")

    def test_n14_checks_e15_e14_claims_and_funnel_d_arm(self) -> None:
        # 1. E15 completed status fails
        ss_path = self.repo / "reports/support-scope.json"
        ss_orig = ss_path.read_text(encoding="utf-8")
        ss = json.loads(ss_orig)
        ss["e_scopes"]["E15"]["status"] = "verified"
        ss_path.write_text(json.dumps(ss), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-14")["status"], "fail")
        ss_path.write_text(ss_orig, encoding="utf-8")

        # 2. E14 moving past in_progress fails unless rsia-v2.2 + a4_09_passed=True
        ss = json.loads(ss_orig)
        ss["e_scopes"]["E14"]["status"] = "verified"
        ss_path.write_text(json.dumps(ss), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-14")["status"], "fail")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.2", a4_09_passed=False), "N-14")["status"], "fail")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.2", a4_09_passed=True), "N-14")["status"], "pass")
        ss_path.write_text(ss_orig, encoding="utf-8")

        # 3. Every forbidden claim in release notes fails (hardcoded independently of production tuple)
        notes = self.repo / "release-notes.md"
        for claim in (
            "\u8d8a\u6539\u8d8a\u597d",
            "\u4f18\u4e8e\u56fa\u5b9a\u6539\u8fdb\u5668",
            "\u81ea\u4e3b\u53d1\u660e\u7b97\u6cd5",
        ):
            with self.subTest(claim=claim):
                notes.write_text(f"This release claims {claim}.\n", encoding="utf-8")
                self.assertEqual(
                    self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory", release_notes=[notes]), "N-14")["status"],
                    "fail",
                )
        notes.unlink()

        # 4. Arm D in schema-compliant A-2/A-3 funnel registrations fails (both "arm" and composite "B0+D")
        reg = self.repo / "reports/experiments/a3-l2-registration.json"
        for arms_payload in (
            [
                {"arm": "A", "origin": "baseline"},
                {"arm": "D", "origin": "evolving"},
            ],
            [
                {"arm": "A", "origin": "baseline"},
                {"arm": "B0+D", "origin": "evolving"},
            ],
            ["A", "B0", "D"],
        ):
            with self.subTest(arms=arms_payload):
                reg.write_text(
                    json.dumps({"schema": "rsia.funnel_registration.v1", "phase": "A-3", "arms": arms_payload}),
                    encoding="utf-8",
                )
                self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-14")["status"], "fail")
        reg.write_text(
            json.dumps(
                {
                    "schema": "rsia.funnel_registration.v1",
                    "phase": "A-3",
                    "arms": [
                        {"arm": "A", "origin": "baseline"},
                        {"arm": "B0+C", "origin": "fixed"},
                    ],
                }
            ),
            encoding="utf-8",
        )
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-14")["status"], "pass")
        reg.unlink()

    def test_n15_rejects_fallbacks_in_schema_or_router(self) -> None:
        s = self.repo / "docs/phase2/norms/n6-control-plane/schemas/model-routing-policy.v1.schema.json"
        orig = s.read_text(encoding="utf-8")
        doc = json.loads(orig)
        doc["properties"]["fallbacks"] = {"type": "array"}
        s.write_text(json.dumps(doc), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-15")["status"], "fail")
        s.write_text(orig, encoding="utf-8")

        r = self.repo / "crates/evo-engine/src/stage_router.rs"
        r.write_text(r.read_text(encoding="utf-8") + "\nfn fallback_on() {}\n", encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-15")["status"], "fail")

    def test_n17_rejects_paid_findings_or_extra_endpoint(self) -> None:
        p = self.repo / "crates/evo-bridge/src/findings.rs"
        orig = p.read_text(encoding="utf-8")
        p.write_text(orig.replace('"/v1/manage/view.findings.list"', '"/v1/manage/source.revoke"', 1), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-17")["status"], "fail")

    def test_n18_deferred_only_on_v2_0_and_enforced_from_v2_1(self) -> None:
        # On current codebase without A-3 dev channel wired, v2.0 defers N-18 and passes,
        # while v2.1 refuses N-18 instead of deferring.
        rep_v20 = ng.evaluate_repo(self.repo, "rsia-v2.0-memory")
        self.assertEqual(self.item(rep_v20, "N-18")["status"], "deferred")
        self.assertTrue(rep_v20["overall_ok"])

        rep_v21 = ng.evaluate_repo(self.repo, "rsia-v2.1-evolved")
        self.assertEqual(self.item(rep_v21, "N-18")["status"], "fail")
        self.assertFalse(rep_v21["overall_ok"])

        # When all three A-3 dev-channel / formal-approval guards are present in production code,
        # N-18 passes on rsia-v2.1-evolved and rsia-v2.2.
        dev_rs = self.repo / "crates/evo-engine/src/dev_channel.rs"
        dev_rs.write_text(
            'pub const ERR: &str = "dev_channel_forbidden_formal_instance";\n'
            'pub const LIM: &str = "dev_channel_unverified";\n',
            encoding="utf-8",
        )
        rs = self.repo / "crates/evo-engine/src/release_store.rs"
        rs.write_text(
            rs.read_text(encoding="utf-8")
            + '\nfn approve_guard() { let _ = "approval_material_mismatch"; let _ = "expected_report_digest"; }\n',
            encoding="utf-8",
        )
        for tag in ("rsia-v2.1-evolved", "rsia-v2.2"):
            rep = ng.evaluate_repo(self.repo, tag)
            self.assertEqual(self.item(rep, "N-18")["status"], "pass", tag)
            self.assertTrue(rep["overall_ok"], rep)

    def test_n19_rejects_evolve_consolidation_trigger_or_environment_drift_finding(self) -> None:
        evolve = self.repo / "crates/evo-bridge/src/evolve.rs"
        evolve.write_text('const OP: &str = "consolidation.trigger";\n', encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-19")["status"], "fail")
        evolve.unlink()

        main_rs = self.repo / "apps/rsia/src/main.rs"
        main_orig = main_rs.read_text(encoding="utf-8")
        main_rs.write_text(main_orig + '\nconst BAD_OP: &str = "consolidation.trigger";\n', encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-19")["status"], "fail")
        main_rs.write_text(main_orig, encoding="utf-8")

        fk_path = self.repo / "docs/phase2/norms/n7-views-findings/findings-kinds.json"
        fk_orig = fk_path.read_text(encoding="utf-8")
        fk = json.loads(fk_orig)
        fk["kinds"].append({"kind": "environment_drift"})
        fk_path.write_text(json.dumps(fk), encoding="utf-8")
        self.assertEqual(self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-19")["status"], "fail")
        fk_path.write_text(fk_orig, encoding="utf-8")

        dispatch = self.repo / "crates/evo-engine/src/dispatch.rs"
        dispatch.write_text(
            dispatch.read_text(encoding="utf-8") + '\nconst WIRED: &str = "monitoring.environment.record";\n',
            encoding="utf-8",
        )
        n19 = self.item(ng.evaluate_repo(self.repo, "rsia-v2.0-memory"), "N-19")
        self.assertEqual(n19["status"], "fail")
        self.assertIn("monitoring.environment.record", n19["detail"])

    def test_cli_rejects_unknown_release_tag_and_early_a4_09_flag(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as caught:
                ng.main(["--repo-root", str(self.repo), "--release-tag", "rsia-v9.9"])
        self.assertEqual(caught.exception.code, 2)

        code, _, stderr = self.run_cli(
            "--repo-root", str(self.repo), "--release-tag", "rsia-v2.0-memory", "--a4-09-passed"
        )
        self.assertEqual(code, 2)
        self.assertIn("rsia-v2.2", stderr)


if __name__ == "__main__":
    unittest.main()
