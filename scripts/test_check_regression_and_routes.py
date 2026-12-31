"""Unit tests for MT-17 regression scan and MT-19 route surface check (plan2:MT-17, plan2:MT-19)."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

ROOT = Path(__file__).resolve().parents[1]


def _make_term(*parts: str) -> str:
    """Assemble synthetic denylist terms at runtime so this test file has zero literal hits."""
    return "".join(parts)


class RegressionScanAndRouteSurfaceTests(unittest.TestCase):
    def _import_checker(self):
        import check_regression_and_routes as checker
        return checker

    def _minimal_mt17_repo(self, base: Path) -> Path:
        gov = base / "governance"
        gov.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / "governance/host-config-paths.txt", gov / "host-config-paths.txt")
        shutil.copy2(ROOT / "governance/vendor-path-denylist.txt", gov / "vendor-path-denylist.txt")
        src = base / "crates" / "sample" / "src"
        src.mkdir(parents=True, exist_ok=True)
        (src / "lib.rs").write_text("pub fn clean() -> u32 { 1 }\n", encoding="utf-8")
        return base

    def _minimal_mt19_repo(self, base: Path) -> Path:
        for rel in (
            "docs/phase2/norms/n4-http-routes/routes.json",
            "crates/evo-http/src/lib.rs",
            "crates/evo-core/src/management_registry.rs",
            "crates/evo-mcp-schema/src/lib.rs",
            "crates/evo-bridge/src/bridge/server.rs",
            "frontend/hub/bff.mjs",
        ):
            dst = base / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / rel, dst)
        return base

    def test_live_repo_passes_mt17_and_mt19(self):
        checker = self._import_checker()
        mt17 = checker.check_mt17_regression_scan(ROOT)
        self.assertEqual(mt17.errors, [], mt17.errors)
        self.assertGreaterEqual(len(mt17.host_paths), 8)
        self.assertGreaterEqual(len(mt17.vendor_terms), 3)
        self.assertGreater(mt17.scanned_files, 50)
        self.assertEqual(mt17.hits, [])

        mt19 = checker.check_mt19_route_surface(ROOT, stage="A-1")
        self.assertEqual(mt19.errors, [], mt19.errors)
        self.assertEqual(len(mt19.serve_routes), 15)
        self.assertIn(("POST", "/v1/host/memory/ingest_trace"), mt19.serve_routes)
        self.assertEqual(len(mt19.bridge_tools), 4)
        self.assertEqual(mt19.bff_route_groups, 4)
        self.assertEqual(mt19.model_proxy_hits, [])

        earlier = checker.check_mt19_route_surface(ROOT, stage="A-0a-Bind")
        self.assertTrue(
            any("unexpected serve routes" in e and "/v1/host/memory/ingest_trace" in e for e in earlier.errors),
            earlier.errors,
        )

        rc = checker.main(["--repo-root", str(ROOT), "--stage", "A-1"])
        self.assertEqual(rc, 0)

    def test_mt17_fails_when_test_entry_added_to_host_paths_and_hit_in_tree(self):
        checker = self._import_checker()
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            added_entry = _make_term(".", "synthetic-host-cfg", "/")
            hp = repo / "governance/host-config-paths.txt"
            hp.write_text(hp.read_text(encoding="utf-8") + f"\n{added_entry}\n", encoding="utf-8")
            (repo / "crates/sample/src/hit.rs").write_text(
                f'pub const BAD: &str = "home/{added_entry}settings.json";\n',
                encoding="utf-8",
            )
            res = checker.check_mt17_regression_scan(repo)
            self.assertNotEqual(res.hits, [])
            self.assertTrue(any(h.term == added_entry and h.path == "crates/sample/src/hit.rs" for h in res.hits))
            self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt17"]), 0)

    def test_mt17_rejects_all_training_substrings_across_all_six_extensions_case_insensitively(self):
        checker = self._import_checker()
        variants = (
            (_make_term("fine", "_", "tun"), "a.rs"),
            (_make_term("FINE", "_", "TUN", "ING"), "b.py"),
            (_make_term("fine", "-", "tun", "e"), "c.mjs"),
            (_make_term("Fine", "-", "Tun"), "d.js"),
            (_make_term("fine", "tun", "e"), "e.sh"),
            (_make_term("FINE", "TUN"), "f.toml"),
        )
        for sample, fname in variants:
            with self.subTest(sample=sample, fname=fname):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt17_repo(Path(tmp))
                    (repo / fname).write_text(f"value = {sample}\n", encoding="utf-8")
                    res = checker.check_mt17_regression_scan(repo)
                    self.assertEqual(len(res.hits), 1, res.hits)
                    self.assertEqual(res.hits[0].path, fname)

    def test_mt17_rejects_host_dotfile_paths_and_excludes_target_eval_and_non_code(self):
        checker = self._import_checker()
        dot_mcp = _make_term(".", "mcp", ".json")
        dot_claude = _make_term(".", "cla", "ude/")
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            # Excluded directories and non-scanned extensions must not trigger.
            (repo / "target").mkdir()
            (repo / "target/gen.rs").write_text(f'"{dot_claude}"\n', encoding="utf-8")
            (repo / "eval").mkdir()
            (repo / "eval/runner.py").write_text(f'"{dot_mcp}"\n', encoding="utf-8")
            (repo / "notes.txt").write_text(f"{dot_claude} {dot_mcp}\n", encoding="utf-8")
            (repo / "sample.json").write_text(json.dumps({"p": dot_mcp}), encoding="utf-8")
            clean = checker.check_mt17_regression_scan(repo)
            self.assertEqual(clean.hits, [], clean.hits)
            self.assertEqual(clean.errors, [], clean.errors)

            # `out/` is NOT excluded by plan2:MT-17 (only target/, eval/, and .git are excluded).
            (repo / "out").mkdir()
            (repo / "out/leaked.py").write_text(f'P = "{dot_mcp}"\n', encoding="utf-8")
            out_hit = checker.check_mt17_regression_scan(repo)
            self.assertEqual(len(out_hit.hits), 1, out_hit.hits)
            self.assertEqual(out_hit.hits[0].path, "out/leaked.py")
            self.assertNotEqual(out_hit.errors, [])
            (repo / "out/leaked.py").unlink()

            # Real dotfile path inside scanned .rs MUST fail.
            (repo / "crates/sample/src/cfg.rs").write_text(
                f'pub const P: &str = "{dot_mcp}";\n',
                encoding="utf-8",
            )
            bad = checker.check_mt17_regression_scan(repo)
            self.assertEqual(len(bad.hits), 1)
            self.assertEqual(bad.hits[0].term, dot_mcp)

    def test_mt17_dotfile_left_boundary_hits_real_paths_and_allows_fixture_filename(self):
        checker = self._import_checker()
        dot_mcp = _make_term(".", "mcp", ".json")
        slash_dot_mcp = _make_term("/", ".", "mcp", ".json")
        dot_claude = _make_term(".", "cla", "ude/")
        home_dot_claude = _make_term("~/", ".", "cla", "ude/")
        fixture_filename = _make_term("cla", "ude-code", ".", "mcp", ".json")

        for sample, expected_term in (
            (dot_mcp, dot_mcp),
            (slash_dot_mcp, dot_mcp),
            (home_dot_claude, dot_claude),
        ):
            with self.subTest(must_hit=sample):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt17_repo(Path(tmp))
                    (repo / "crates/sample/src/hit.rs").write_text(
                        f'pub const P: &str = "{sample}";\n',
                        encoding="utf-8",
                    )
                    res = checker.check_mt17_regression_scan(repo)
                    self.assertEqual(len(res.hits), 1, res.hits)
                    self.assertEqual(res.hits[0].term, expected_term)
                    self.assertNotEqual(res.errors, [])

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            (repo / "crates/sample/src/ok.rs").write_text(
                f'pub const FIXTURE: &str = "{fixture_filename}";\n',
                encoding="utf-8",
            )
            res = checker.check_mt17_regression_scan(repo)
            self.assertEqual(res.hits, [], res.hits)
            self.assertEqual(res.errors, [], res.errors)

    def test_mt17_rejects_duplicate_entries_across_and_within_denylists(self):
        checker = self._import_checker()
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            dup = _make_term(".", "cla", "ude/")
            vp = repo / "governance/vendor-path-denylist.txt"
            vp.write_text(vp.read_text(encoding="utf-8") + f"\n{dup}\n", encoding="utf-8")
            res = checker.check_mt17_regression_scan(repo)
            self.assertTrue(any("duplicate" in e.lower() for e in res.errors), res.errors)

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            vp = repo / "governance/vendor-path-denylist.txt"
            vp.write_text(
                vp.read_text(encoding="utf-8") + f"\n{_make_term('fine', 'tun')}\n",
                encoding="utf-8",
            )
            res = checker.check_mt17_regression_scan(repo)
            self.assertTrue(any("duplicate" in e.lower() for e in res.errors), res.errors)

    def test_mt19_rejects_extra_model_forwarding_route_in_serve(self):
        checker = self._import_checker()
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            http_lib = repo / "crates/evo-http/src/lib.rs"
            src = http_lib.read_text(encoding="utf-8")
            target = '.route("/v1/host/application", post(record_application))'
            self.assertIn(target, src)
            http_lib.write_text(
                src.replace(
                    target,
                    target + '\n        .route("/v1/messages", post(proxy_model))',
                    1,
                ),
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertNotEqual(res.errors, [])
            self.assertNotEqual(res.model_proxy_hits, [])
            self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt19"]), 0)

        # Extra non-proxy serve route must also be rejected strictly by route set equality.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            http_lib = repo / "crates/evo-http/src/lib.rs"
            src = http_lib.read_text(encoding="utf-8")
            target = '.route("/v1/host/application", post(record_application))'
            http_lib.write_text(
                src.replace(
                    target,
                    target + '\n        .route("/v1/debug/extra", get(extra_handler))',
                    1,
                ),
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertEqual(res.model_proxy_hits, [])
            self.assertTrue(any("unexpected serve routes" in e and "/v1/debug/extra" in e for e in res.errors), res.errors)

    def test_mt19_rejects_missing_or_wrong_method_serve_route(self):
        checker = self._import_checker()
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            http_lib = repo / "crates/evo-http/src/lib.rs"
            src = http_lib.read_text(encoding="utf-8")
            http_lib.write_text(
                src.replace('router.route("/v2/health", get(v2_health))', "router", 1),
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertTrue(any("/v2/health" in e for e in res.errors), res.errors)

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            http_lib = repo / "crates/evo-http/src/lib.rs"
            src = http_lib.read_text(encoding="utf-8")
            http_lib.write_text(
                src.replace('router.route("/v2/health", get(v2_health))', 'router.route("/v2/health", post(v2_health))', 1),
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertNotEqual(res.errors, [])

    def test_mt19_rejects_extra_bridge_tool_and_model_proxy_in_bff(self):
        checker = self._import_checker()
        # Rename a tool while keeping TOOL_COUNT == 4 so the tool-name set assertion is tested alone.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            schema_lib = repo / "crates/evo-mcp-schema/src/lib.rs"
            src = schema_lib.read_text(encoding="utf-8")
            schema_lib.write_text(
                src.replace('"evo_inspect"', '"evo_proxy"', 1),
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertTrue(any("bridge MCP tool set mismatch" in e for e in res.errors), res.errors)

        # Model-forwarding upstream path inside bff.mjs keeping exact 4 route kinds tests MODEL_PROXY_PATTERNS alone.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            bff = repo / "frontend/hub/bff.mjs"
            src = bff.read_text(encoding="utf-8")
            bff.write_text(
                src.replace(
                    "forward(state, 'GET', '/v2/health'",
                    "forward(state, 'POST', '/v1/chat/completions'",
                    1,
                ),
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertEqual(res.bff_route_groups, 4)
            self.assertNotEqual(res.model_proxy_hits, [])
            self.assertNotEqual(res.errors, [])

        # Missing bridge server.rs or missing frontend/hub/bff.mjs must fail closed.
        for missing_rel in ("crates/evo-bridge/src/bridge/server.rs", "frontend/hub/bff.mjs"):
            with self.subTest(missing=missing_rel):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt19_repo(Path(tmp))
                    (repo / missing_rel).unlink()
                    res = checker.check_mt19_route_surface(repo, stage="A-1")
                    self.assertTrue(any(missing_rel in e for e in res.errors), res.errors)

    def test_mt19_rejects_router_mount_bypasses_and_routes_in_other_rs_files(self):
        checker = self._import_checker()
        target = '.route("/v1/host/application", post(record_application))'
        for label, snippet in (
            ("route_service", '.route_service("/v1/messages", proxy_service)'),
            ("nest_service", '.nest_service("/v1/messages", proxy_service)'),
            ("nest", '.nest("/v1/messages", proxy_router)'),
            ("merge", '.merge(proxy_router)'),
            ("fallback", '.fallback(proxy_handler)'),
            ("fallback_service", '.fallback_service(proxy_service)'),
        ):
            with self.subTest(bypass=label):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt19_repo(Path(tmp))
                    http_lib = repo / "crates/evo-http/src/lib.rs"
                    src = http_lib.read_text(encoding="utf-8")
                    self.assertIn(target, src)
                    http_lib.write_text(src.replace(target, f"{target}\n        {snippet}", 1), encoding="utf-8")
                    res = checker.check_mt19_route_surface(repo, stage="A-1")
                    self.assertNotEqual(res.errors, [], f"{label} must fail MT-19")
                    self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt19"]), 0)

        # Adding .route("/v1/messages", ...) in another production .rs file under crates/ or apps/ must fail.
        for other_rel in ("crates/evo-http/src/other_router.rs", "apps/rsia/src/other_router.rs"):
            with self.subTest(other_file=other_rel):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt19_repo(Path(tmp))
                    p = repo / other_rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(
                        'pub fn hidden(r: axum::Router) -> axum::Router {\n'
                        '    r.route("/v1/messages", axum::routing::post(proxy))\n'
                        '}\n',
                        encoding="utf-8",
                    )
                    res = checker.check_mt19_route_surface(repo, stage="A-1")
                    self.assertNotEqual(res.errors, [], f"{other_rel} route must fail MT-19")
                    self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt19"]), 0)

    def test_mt19_does_not_truncate_production_code_after_cfg_test_item(self):
        checker = self._import_checker()
        # Production route after an earlier #[cfg(test)] helper item MUST still be caught.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            other = repo / "crates/evo-http/src/mixed.rs"
            other.write_text(
                "#[cfg(test)]\n"
                "fn test_only_helper() {\n"
                "    let _ = 1;\n"
                "}\n\n"
                "pub fn prod_after_test_item(r: axum::Router) -> axum::Router {\n"
                '    r.route("/v1/messages", axum::routing::post(proxy))\n'
                "}\n",
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertNotEqual(res.errors, [], "route after #[cfg(test)] item must fail MT-19")
            self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt19"]), 0)

        # Conversely, a route ONLY inside #[cfg(test)] mod tests { ... } must be ignored.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            other = repo / "crates/evo-http/src/test_only_mount.rs"
            other.write_text(
                "pub fn prod_ok() -> u32 { 1 }\n\n"
                "#[cfg(test)]\n"
                "mod tests {\n"
                "    fn dummy_router(r: axum::Router) -> axum::Router {\n"
                '        r.route("/v1/messages", axum::routing::post(proxy))\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )
            res = checker.check_mt19_route_surface(repo, stage="A-1")
            self.assertEqual(res.errors, [], res.errors)

    def test_mt17_registered_host_path_exceptions_are_per_file_bounded_and_never_exempt_training_terms(self):
        checker = self._import_checker()
        self.assertEqual(checker.EXPECTED_HOST_PATH_EXCEPTION_COUNT, 2)
        self.assertEqual(len(checker.HOST_PATH_SCAN_EXCEPTIONS), checker.EXPECTED_HOST_PATH_EXCEPTION_COUNT)
        registered_paths = tuple(e.path for e in checker.HOST_PATH_SCAN_EXCEPTIONS)
        self.assertEqual(
            registered_paths,
            ("scripts/test_runner_sandbox.py", "scripts/test_two_arm_runner.py"),
        )
        for entry in checker.HOST_PATH_SCAN_EXCEPTIONS:
            self.assertTrue(entry.reason.strip())
            self.assertIsNotNone(checker.HOST_PATH_EXCEPTION_PATH_RE.fullmatch(entry.path))
            self.assertTrue((ROOT / entry.path).is_file())

        dot_mcp = _make_term(".", "mcp", ".json")
        dot_codex = _make_term(".", "co", "dex/")
        train_term = _make_term("fine", "_", "tun")

        # 1) Registered sandbox test files may hold host-config path fixture strings.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            scripts_dir = repo / "scripts"
            scripts_dir.mkdir(parents=True, exist_ok=True)
            for rel_path in registered_paths:
                (repo / rel_path).write_text(
                    f'FIXTURES = ("{dot_mcp}", "{dot_codex}")\n',
                    encoding="utf-8",
                )
            ok = checker.check_mt17_regression_scan(repo)
            self.assertEqual(ok.hits, [], ok.hits)
            self.assertEqual(ok.errors, [], ok.errors)

            # 2) Unregistered scripts/test_* file containing host-config path MUST still fail.
            (scripts_dir / "test_unregistered.py").write_text(
                f'BAD = "{dot_mcp}"\n',
                encoding="utf-8",
            )
            unreg = checker.check_mt17_regression_scan(repo)
            self.assertEqual(len(unreg.hits), 1, unreg.hits)
            self.assertEqual(unreg.hits[0].path, "scripts/test_unregistered.py")
            self.assertNotEqual(unreg.errors, [])

        # 3) Registered host-path exceptions NEVER exempt training substrings from vendor-path-denylist.txt.
        for rel_path in registered_paths:
            with self.subTest(training_in=rel_path):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt17_repo(Path(tmp))
                    scripts_dir = repo / "scripts"
                    scripts_dir.mkdir(parents=True, exist_ok=True)
                    (repo / rel_path).write_text(
                        f'BAD = "{train_term}"\n',
                        encoding="utf-8",
                    )
                    bad_train = checker.check_mt17_regression_scan(repo)
                    self.assertEqual(len(bad_train.hits), 1, bad_train.hits)
                    self.assertEqual(bad_train.hits[0].source, "vendor-path-denylist.txt")
                    self.assertNotEqual(bad_train.errors, [])

        # 4) Exceptions outside scripts/test_*.py MUST be rejected even when count matches.
        for bad_path in (
            "crates/sample/src/lib.rs",
            "scripts/helper.py",
            "scripts/test_sub/nested.py",
            "scripts/test_../escape.py",
        ):
            with self.subTest(bad_path=bad_path):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt17_repo(Path(tmp))
                    res = checker.check_mt17_regression_scan(
                        repo,
                        host_path_exceptions=(
                            checker.HostPathScanException(path=bad_path, reason="invalid scope"),
                        ),
                        expected_exception_count=1,
                    )
                    self.assertTrue(any("scripts/test_" in e for e in res.errors), res.errors)

        # 5) Wrong exception count, empty reason, or duplicate path MUST be rejected.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt17_repo(Path(tmp))
            wrong_count = checker.check_mt17_regression_scan(repo, host_path_exceptions=())
            self.assertTrue(any("expected exactly" in e for e in wrong_count.errors), wrong_count.errors)

            blank_reason = checker.check_mt17_regression_scan(
                repo,
                host_path_exceptions=(
                    checker.HostPathScanException(path="scripts/test_runner_sandbox.py", reason="   "),
                ),
                expected_exception_count=1,
            )
            self.assertTrue(any("reason" in e.lower() for e in blank_reason.errors), blank_reason.errors)

            dup_path = checker.check_mt17_regression_scan(
                repo,
                host_path_exceptions=(
                    checker.HostPathScanException(path="scripts/test_runner_sandbox.py", reason="r1"),
                    checker.HostPathScanException(path="scripts/test_runner_sandbox.py", reason="r2"),
                ),
                expected_exception_count=2,
            )
            self.assertTrue(any("duplicate" in e.lower() for e in dup_path.errors), dup_path.errors)

    def test_mt19_bff_route_signature_allows_only_exact_forms(self):
        checker = self._import_checker()
        exact_new = "function route(url, views = VIEWS) {"

        # Positive: exact 2-arg form (live repo) and legacy 1-arg form both pass.
        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            res = checker.check_mt19_route_surface(repo, stage="A-0a-Bind")
            self.assertEqual(res.errors, [], res.errors)
            self.assertEqual(res.bff_route_groups, 4)

        with tempfile.TemporaryDirectory() as tmp:
            repo = self._minimal_mt19_repo(Path(tmp))
            bff = repo / "frontend/hub/bff.mjs"
            src = bff.read_text(encoding="utf-8")
            self.assertIn(exact_new, src)
            legacy = src.replace(exact_new, "function route(url) {", 1)
            legacy = legacy.replace("if (views.includes(view))", "if (VIEWS.includes(view))", 1)
            legacy = legacy.replace("const target = route(request.url, state.views);", "const target = route(request.url);", 1)
            legacy = legacy.replace(", views = VIEWS }) {", " }) {", 1)
            legacy = legacy.replace(
                "  if (!Array.isArray(views) || views.some((name) => typeof name !== 'string' || !ALLOWED_VIEWS.has(name))) {\n"
                "    throw badArguments();\n"
                "  }\n"
                "  const allowedViews = Object.freeze([...new Set(views)]);\n",
                "",
                1,
            )
            legacy = legacy.replace(", views: allowedViews };", " };", 1)
            bff.write_text(legacy, encoding="utf-8")
            res = checker.check_mt19_route_surface(repo, stage="A-0a-Bind")
            self.assertEqual(res.errors, [], res.errors)
            self.assertEqual(res.bff_route_groups, 4)

        # Negative: any other parameter shape in route(...) MUST fail.
        bad_signatures = (
            ("missing_default", "function route(url, views) {"),
            ("empty_default", "function route(url, views = []) {"),
            ("h1_views_default", "function route(url, views = H1_VIEWS) {"),
            ("renamed_param", "function route(url, list = VIEWS) {"),
            ("extra_param", "function route(url, views = VIEWS, extra) {"),
            ("destructured_param", "function route(url, { views = VIEWS }) {"),
            ("rest_param", "function route(url, ...views) {"),
        )
        for label, bad_sig in bad_signatures:
            with self.subTest(bad_sig=label):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt19_repo(Path(tmp))
                    bff = repo / "frontend/hub/bff.mjs"
                    src = bff.read_text(encoding="utf-8")
                    bff.write_text(src.replace(exact_new, bad_sig, 1), encoding="utf-8")
                    res = checker.check_mt19_route_surface(repo, stage="A-0a-Bind")
                    self.assertNotEqual(res.errors, [], f"{label} must fail MT-19")
                    self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt19"]), 0)

    def test_mt19_bff_create_bff_requires_unweakened_allowed_views_filter(self):
        checker = self._import_checker()
        guard_block = (
            "  if (!Array.isArray(views) || views.some((name) => typeof name !== 'string' || !ALLOWED_VIEWS.has(name))) {\n"
            "    throw badArguments();\n"
            "  }"
        )
        freeze_line = "  const allowedViews = Object.freeze([...new Set(views)]);"
        state_line = "  const state = { authority, upstream, config, token, staticDir, render, upstreamMs, agent, views: allowedViews };"
        allowed_def = "const ALLOWED_VIEWS = new Set(VIEWS);"
        route_call = "  const target = route(request.url, state.views);"

        mutations = (
            ("delete_guard", guard_block, ""),
            (
                "comment_out_guard_line",
                guard_block,
                "\n".join(f"  // {line.strip()}" for line in guard_block.splitlines()),
            ),
            ("comment_out_guard_block", guard_block, f"  /*\n{guard_block}\n  */"),
            (
                "wrap_guard_in_dead_if",
                guard_block,
                f"  if (false) {{\n{guard_block}\n  }}",
            ),
            (
                "drop_allowed_views_has",
                "typeof name !== 'string' || !ALLOWED_VIEWS.has(name)",
                "typeof name !== 'string'",
            ),
            (
                "invert_allowed_views_has",
                "!ALLOWED_VIEWS.has(name)",
                "ALLOWED_VIEWS.has(name)",
            ),
            ("weaken_some_to_every", "views.some(", "views.every("),
            (
                "weaken_or_to_and",
                "!Array.isArray(views) || views.some(",
                "!Array.isArray(views) && views.some(",
            ),
            (
                "drop_is_array_check",
                "!Array.isArray(views) || views.some(",
                "views.some(",
            ),
            (
                "drop_typeof_check",
                "typeof name !== 'string' || !ALLOWED_VIEWS.has(name)",
                "!ALLOWED_VIEWS.has(name)",
            ),
            (
                "replace_throw_with_noop",
                guard_block,
                guard_block.replace("throw badArguments();", "void badArguments();"),
            ),
            (
                "weaken_allowed_views_set",
                allowed_def,
                "const ALLOWED_VIEWS = new Set([...VIEWS, 'admin.write']);",
            ),
            (
                "drop_freeze_copy",
                freeze_line,
                "  const allowedViews = views;",
            ),
            (
                "pass_raw_views_to_state",
                state_line,
                state_line.replace("views: allowedViews", "views"),
            ),
            (
                "bypass_state_views_at_route_call",
                route_call,
                "  const target = route(request.url, VIEWS_OVERRIDE);",
            ),
            (
                "drop_views_includes_gate_in_route",
                "if (views.includes(view)) return { method: 'POST', kind: 'view', view };",
                "if (view) return { method: 'POST', kind: 'view', view };",
            ),
        )
        for label, old, new in mutations:
            with self.subTest(mutation=label):
                with tempfile.TemporaryDirectory() as tmp:
                    repo = self._minimal_mt19_repo(Path(tmp))
                    bff = repo / "frontend/hub/bff.mjs"
                    src = bff.read_text(encoding="utf-8")
                    self.assertIn(old, src, f"test fixture missing anchor for {label}")
                    bff.write_text(src.replace(old, new, 1), encoding="utf-8")
                    res = checker.check_mt19_route_surface(repo, stage="A-0a-Bind")
                    self.assertNotEqual(res.errors, [], f"mutation {label} must fail MT-19")
                    self.assertNotEqual(checker.main(["--repo-root", str(repo), "--only-mt19"]), 0)


if __name__ == "__main__":
    unittest.main()
