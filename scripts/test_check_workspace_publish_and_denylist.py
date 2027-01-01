"""Tests for workspace publish=[] and orchestrator denylist checks (plan2:A1-04, plan2:AM-10, plan2:D-37)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_workspace_publish_and_denylist as mod  # noqa: E402


def _make_fake_cargo(
    tools_dir: Path,
    *,
    stdout_text: str,
    exit_code: int = 0,
    stderr_text: str = "",
    argv_log: Path | None = None,
) -> Path:
    tools_dir.mkdir(parents=True, exist_ok=True)
    cargo_path = tools_dir / "cargo"
    log_line = (
        f"pathlib.Path({str(argv_log)!r}).write_text(json.dumps(sys.argv[1:]), encoding='utf-8')\n"
        if argv_log is not None
        else ""
    )
    script = (
        f"#!{sys.executable}\n"
        "import json, pathlib, sys\n"
        f"{log_line}"
        f"sys.stdout.write({stdout_text!r})\n"
        f"sys.stderr.write({stderr_text!r})\n"
        f"raise SystemExit({exit_code})\n"
    )
    cargo_path.write_text(script, encoding="utf-8")
    os.chmod(cargo_path, 0o755)
    return cargo_path


def _make_clean_denylist_repo(base: Path) -> Path:
    """Create a minimal synthetic repo tree with all 4 A1-04 scan scopes clean."""
    (base / "governance").mkdir(parents=True, exist_ok=True)
    (base / "governance" / "orchestrator-denylist.txt").write_text(
        "# Test denylist\n--dispatch-id\ndispatchId\nrefs/orca/\norca\n",
        encoding="utf-8",
    )
    (base / "crates" / "rsia-checkpoint" / "src").mkdir(parents=True, exist_ok=True)
    (base / "crates" / "rsia-checkpoint" / "Cargo.toml").write_text(
        '[package]\nname = "rsia-checkpoint"\nversion = "0.1.0"\nedition = "2024"\npublish = false\n',
        encoding="utf-8",
    )
    (base / "crates" / "rsia-checkpoint" / "src" / "lib.rs").write_text(
        '// git status --porcelain; orchestrator concept excluded; --step-key refs/rsia/checkpoints/s1\n'
        'pub const KIND: &str = "checkpoint";\n',
        encoding="utf-8",
    )
    (base / "crates" / "evo-bridge" / "src").mkdir(parents=True, exist_ok=True)
    (base / "crates" / "evo-bridge" / "Cargo.toml").write_text(
        '[package]\nname = "evo-bridge"\nversion = "0.1.0"\nedition = "2024"\npublish = false\n',
        encoding="utf-8",
    )
    (base / "crates" / "evo-bridge" / "src" / "lib.rs").write_text(
        'pub const ROOT_BUDGET_COL: &str = "dispatch_id";\n'
        'pub const GROUP_COL: &str = "dispatch_group_id";\n',
        encoding="utf-8",
    )
    mig = base / "crates" / "evo-storage" / "migrations"
    mig.mkdir(parents=True, exist_ok=True)
    (mig / "0009_memory_substrate.sql").write_text(
        "CREATE TABLE IF NOT EXISTS memory_records (record_id TEXT PRIMARY KEY);\n",
        encoding="utf-8",
    )
    (mig / "0010_model_routing.sql").write_text(
        "CREATE TABLE IF NOT EXISTS routing_policies (policy_id TEXT PRIMARY KEY);\n",
        encoding="utf-8",
    )
    return base


class WorkspacePublishAndDenylistTests(unittest.TestCase):
    def test_committed_denylist_file_matches_initial_plan2_contract(self) -> None:
        denylist_path = ROOT / "governance" / "orchestrator-denylist.txt"
        self.assertTrue(denylist_path.is_file())
        self.assertFalse(denylist_path.is_symlink())
        raw = denylist_path.read_bytes()
        self.assertNotIn(b"\r", raw)
        text = raw.decode("utf-8")
        self.assertTrue(all(ord(ch) < 128 for ch in text))
        terms = mod.load_denylist(denylist_path)
        self.assertEqual(terms, ["--dispatch-id", "dispatchId", "refs/orca/", "orca"])

    def test_real_repository_denylist_scan_passes_cleanly(self) -> None:
        res = mod.check_orchestrator_denylist(ROOT)
        self.assertTrue(res["ok"], f"unexpected denylist failures: {res['errors']}")
        self.assertEqual(res["hits"], [])
        self.assertGreaterEqual(res["scanned_file_count"], 40)
        self.assertEqual(res["term_count"], 4)

        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "check_workspace_publish_and_denylist.py"),
                "--repo-root",
                str(ROOT),
                "--check-denylist",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("ORCHESTRATOR_DENYLIST_OK", proc.stdout)

    def test_denylist_hits_all_four_terms_and_all_four_scopes_case_insensitively(self) -> None:
        cases = [
            ("checkpoint_flag_lower", "crates/rsia-checkpoint/src/lib.rs", 'let arg = "--dispatch-id";\n', "--dispatch-id"),
            ("checkpoint_flag_upper", "crates/rsia-checkpoint/src/lib.rs", 'let arg = "--DISPATCH-ID=42";\n', "--dispatch-id"),
            ("bridge_camel_case", "crates/evo-bridge/src/lib.rs", 'const KEY: &str = "dispatchId";\n', "dispatchId"),
            ("bridge_camel_upper", "crates/evo-bridge/src/lib.rs", 'const KEY: &str = "my_DISPATCHID";\n', "dispatchId"),
            ("checkpoint_refs_orca", "crates/rsia-checkpoint/src/lib.rs", 'const R: &str = "refs/orca/step-1";\n', "refs/orca/"),
            ("bridge_refs_orca_upper", "crates/evo-bridge/src/lib.rs", 'const R: &str = "REFS/ORCA/";\n', "refs/orca/"),
            ("mig_0009_orca", "crates/evo-storage/migrations/0009_memory_substrate.sql", "-- orca table\n", "orca"),
            ("mig_0010_orca_snake", "crates/evo-storage/migrations/0010_model_routing.sql", "-- ORCA_POLICY\n", "orca"),
            ("bridge_filename_orca", "crates/evo-bridge/src/orca.rs", "pub fn clean() {}\n", "orca"),
            ("checkpoint_toml_orca", "crates/rsia-checkpoint/notes.toml", 'engine = "orca"\n', "orca"),
            ("bridge_extensionless_dispatch_id", "crates/evo-bridge/README", "legacy key dispatchId\n", "dispatchId"),
        ]
        for label, rel_path, content, expected_term in cases:
            with self.subTest(hit=label):
                with tempfile.TemporaryDirectory(prefix="rsia-a104-hit-") as td:
                    repo = _make_clean_denylist_repo(Path(td))
                    target = repo / rel_path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                    res = mod.check_orchestrator_denylist(repo)
                    self.assertFalse(res["ok"], f"{label} must fail denylist check")
                    hit_terms = {h["term"] for h in res["hits"]}
                    self.assertIn(expected_term, hit_terms)

                    proc = subprocess.run(
                        [
                            sys.executable,
                            str(SCRIPTS_DIR / "check_workspace_publish_and_denylist.py"),
                            "--repo-root",
                            str(repo),
                            "--check-denylist",
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertIn(expected_term, proc.stderr)

    def test_denylist_word_boundaries_and_out_of_scope_exclusions_do_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rsia-a104-neg-") as td:
            repo = _make_clean_denylist_repo(Path(td))
            (repo / "crates" / "rsia-checkpoint" / "src" / "safe.rs").write_text(
                '// Safe words: orchestrator, porcelain, corca, orca2, dispatch_id, dispatch_group_id, --step-key, refs/rsia/checkpoints/s1\n',
                encoding="utf-8",
            )
            # Out-of-scope files (existing Phase-1 migrations & non-Phase-2 crates) are NOT scanned.
            (repo / "crates" / "evo-storage" / "migrations" / "0005_root_budget.sql").write_text(
                "-- dispatch_id dispatch_group_id dispatchId orca\n",
                encoding="utf-8",
            )
            (repo / "crates" / "evo-engine" / "src").mkdir(parents=True, exist_ok=True)
            (repo / "crates" / "evo-engine" / "src" / "lib.rs").write_text(
                'pub const NOTE: &str = "orca --dispatch-id dispatchId refs/orca/";\n',
                encoding="utf-8",
            )
            res = mod.check_orchestrator_denylist(repo)
            self.assertTrue(res["ok"], f"unexpected false positives: {res}")
            self.assertEqual(res["hits"], [])

    def test_denylist_fail_closed_on_missing_empty_dup_symlink_or_non_utf8(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rsia-a104-err-") as td:
            base = Path(td)

            # Missing denylist file
            r1 = _make_clean_denylist_repo(base / "missing-dl")
            (r1 / "governance" / "orchestrator-denylist.txt").unlink()
            self.assertFalse(mod.check_orchestrator_denylist(r1)["ok"])

            # Empty/comments-only denylist
            r2 = _make_clean_denylist_repo(base / "empty-dl")
            (r2 / "governance" / "orchestrator-denylist.txt").write_text("# only comment\n\n", encoding="utf-8")
            self.assertFalse(mod.check_orchestrator_denylist(r2)["ok"])

            # Duplicate term (case-insensitive)
            r3 = _make_clean_denylist_repo(base / "dup-dl")
            (r3 / "governance" / "orchestrator-denylist.txt").write_text("orca\nORCA\n", encoding="utf-8")
            self.assertFalse(mod.check_orchestrator_denylist(r3)["ok"])

            # Missing required migration file
            r4 = _make_clean_denylist_repo(base / "missing-scope")
            for p in list((r4 / "crates" / "evo-storage" / "migrations").glob("0010_*.sql")):
                p.unlink()
            self.assertFalse(mod.check_orchestrator_denylist(r4)["ok"])

            # Missing required scan scope directory
            r4b = _make_clean_denylist_repo(base / "missing-dir")
            for root_dir, subdirs, fnames in os.walk(r4b / "crates" / "rsia-checkpoint", topdown=False):
                for fn in fnames:
                    (Path(root_dir) / fn).unlink()
                for sd in subdirs:
                    (Path(root_dir) / sd).rmdir()
            (r4b / "crates" / "rsia-checkpoint").rmdir()
            res_missing_dir = mod.check_orchestrator_denylist(r4b)
            self.assertFalse(res_missing_dir["ok"])
            self.assertTrue(
                any("missing" in err and "rsia-checkpoint" in err for err in res_missing_dir["errors"]),
                res_missing_dir["errors"],
            )

            # Empty required scan scope directory (zero files)
            r4c = _make_clean_denylist_repo(base / "empty-dir")
            for root_dir, subdirs, fnames in os.walk(r4c / "crates" / "evo-bridge", topdown=False):
                for fn in fnames:
                    (Path(root_dir) / fn).unlink()
                for sd in subdirs:
                    (Path(root_dir) / sd).rmdir()
            res_empty_dir = mod.check_orchestrator_denylist(r4c)
            self.assertFalse(res_empty_dir["ok"])
            self.assertTrue(
                any("zero files" in err and "evo-bridge" in err for err in res_empty_dir["errors"]),
                res_empty_dir["errors"],
            )

            # Symlink file inside scan scope
            r5 = _make_clean_denylist_repo(base / "sym-scope")
            ext = base / "external.rs"
            ext.write_text("pub fn x() {}\n", encoding="utf-8")
            (r5 / "crates" / "evo-bridge" / "src" / "link.rs").symlink_to(ext)
            self.assertFalse(mod.check_orchestrator_denylist(r5)["ok"])

            # Symlink subdirectory inside scan scope (must fail, never silently skip)
            r5b = _make_clean_denylist_repo(base / "sym-subdir")
            ext_dir = base / "external-dir"
            ext_dir.mkdir()
            (ext_dir / "clean.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            (r5b / "crates" / "evo-bridge" / "src" / "linked_sub").symlink_to(ext_dir, target_is_directory=True)
            res_sym_sub = mod.check_orchestrator_denylist(r5b)
            self.assertFalse(res_sym_sub["ok"])
            self.assertTrue(
                any("symlink" in err and "linked_sub" in err for err in res_sym_sub["errors"]),
                res_sym_sub["errors"],
            )

            # Top-level scan scope directory replaced by a symlink (must fail)
            r5c = _make_clean_denylist_repo(base / "sym-top-dir")
            for root_dir, subdirs, fnames in os.walk(r5c / "crates" / "evo-bridge", topdown=False):
                for fn in fnames:
                    (Path(root_dir) / fn).unlink()
                for sd in subdirs:
                    (Path(root_dir) / sd).rmdir()
            (r5c / "crates" / "evo-bridge").rmdir()
            (r5c / "crates" / "evo-bridge").symlink_to(ext_dir, target_is_directory=True)
            res_sym_top = mod.check_orchestrator_denylist(r5c)
            self.assertFalse(res_sym_top["ok"])
            self.assertTrue(
                any("symlink" in err and "evo-bridge" in err for err in res_sym_top["errors"]),
                res_sym_top["errors"],
            )

            # Non-UTF-8 bytes in scanned source file
            r6 = _make_clean_denylist_repo(base / "non-utf8")
            (r6 / "crates" / "rsia-checkpoint" / "src" / "bad.rs").write_bytes(b"\xff\xfe// hidden\n")
            self.assertFalse(mod.check_orchestrator_denylist(r6)["ok"])

    def test_publish_check_with_standin_cargo_enforces_empty_publish_on_every_member(self) -> None:
        with tempfile.TemporaryDirectory(prefix="rsia-a104-pub-") as td:
            base = Path(td)
            repo = base / "repo"
            repo.mkdir()
            (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["a", "b", "c"]\n', encoding="utf-8")

            # Positive: all 3 members (including rsia-checkpoint) have publish == []
            ok_meta = {
                "workspace_members": ["id-a", "id-b", "id-c"],
                "packages": [
                    {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                    {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml", "publish": []},
                    {"id": "id-c", "name": "evo-core", "manifest_path": "/r/c/Cargo.toml", "publish": []},
                ],
            }
            argv_log = base / "argv.json"
            fake_ok = _make_fake_cargo(base / "bin-ok", stdout_text=json.dumps(ok_meta), argv_log=argv_log)
            res_ok = mod.check_workspace_publish(repo, cargo_bin=str(fake_ok))
            self.assertTrue(res_ok["ok"], res_ok["errors"])
            self.assertEqual(res_ok["member_count"], 3)
            self.assertEqual(res_ok["checked_members"], ["evo-bridge", "evo-core", "rsia-checkpoint"])
            logged_argv = json.loads(argv_log.read_text(encoding="utf-8"))
            self.assertEqual(
                logged_argv[:5],
                ["metadata", "--no-deps", "--format-version", "1", "--locked"],
            )

            # Negative cases: second/third member violates publish == [], missing member, wrong type, bad JSON, nonzero exit
            bad_payloads = [
                (
                    "member_missing_publish_field",
                    json.dumps({
                        "workspace_members": ["id-a", "id-b"],
                        "packages": [
                            {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                            {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml"},
                        ],
                    }),
                    0,
                    "evo-bridge",
                ),
                (
                    "third_member_publish_null",
                    json.dumps({
                        "workspace_members": ["id-a", "id-b", "id-c"],
                        "packages": [
                            {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                            {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml", "publish": []},
                            {"id": "id-c", "name": "evo-core", "manifest_path": "/r/c/Cargo.toml", "publish": None},
                        ],
                    }),
                    0,
                    "evo-core",
                ),
                (
                    "member_publish_nonempty_registry",
                    json.dumps({
                        "workspace_members": ["id-a", "id-b"],
                        "packages": [
                            {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                            {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml", "publish": ["crates-io"]},
                        ],
                    }),
                    0,
                    "evo-bridge",
                ),
                (
                    "member_publish_bool_instead_of_list",
                    json.dumps({
                        "workspace_members": ["id-a"],
                        "packages": [
                            {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": False},
                        ],
                    }),
                    0,
                    "rsia-checkpoint",
                ),
                (
                    "empty_workspace_members",
                    json.dumps({"workspace_members": [], "packages": []}),
                    0,
                    "workspace_members",
                ),
                (
                    "workspace_member_missing_from_packages",
                    json.dumps({
                        "workspace_members": ["id-a", "id-missing"],
                        "packages": [
                            {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                        ],
                    }),
                    0,
                    "id-missing",
                ),
                (
                    "missing_required_rsia_checkpoint",
                    json.dumps({
                        "workspace_members": ["id-b"],
                        "packages": [
                            {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml", "publish": []},
                        ],
                    }),
                    0,
                    "rsia-checkpoint",
                ),
                (
                    "duplicate_json_key",
                    '{"workspace_members":["id-a"],"workspace_members":["id-a"],"packages":[]}',
                    0,
                    "duplicate",
                ),
                (
                    "cargo_nonzero_exit",
                    "",
                    101,
                    "cargo metadata",
                ),
            ]
            for label, payload, rc, expected_substr in bad_payloads:
                with self.subTest(bad_publish=label):
                    fake_bad = _make_fake_cargo(base / f"bin-{label}", stdout_text=payload, exit_code=rc, stderr_text="boom")
                    res_bad = mod.check_workspace_publish(repo, cargo_bin=str(fake_bad))
                    self.assertFalse(res_bad["ok"], f"{label} must fail publish check")
                    joined = " | ".join(res_bad["errors"]).lower()
                    self.assertIn(expected_substr.lower(), joined)

    def test_cli_subprocess_exit_codes_for_publish_and_default_no_flag_mode(self) -> None:
        script_path = str(SCRIPTS_DIR / "check_workspace_publish_and_denylist.py")
        with tempfile.TemporaryDirectory(prefix="rsia-a104-cli-") as td:
            base = Path(td)
            repo = _make_clean_denylist_repo(base / "repo")
            (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["a", "b"]\n', encoding="utf-8")

            ok_meta = json.dumps({
                "workspace_members": ["id-a", "id-b"],
                "packages": [
                    {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                    {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml", "publish": []},
                ],
            })
            bad_meta = json.dumps({
                "workspace_members": ["id-a", "id-b"],
                "packages": [
                    {"id": "id-a", "name": "rsia-checkpoint", "manifest_path": "/r/a/Cargo.toml", "publish": []},
                    {"id": "id-b", "name": "evo-bridge", "manifest_path": "/r/b/Cargo.toml", "publish": None},
                ],
            })
            fake_ok = _make_fake_cargo(base / "bin-ok", stdout_text=ok_meta)
            fake_bad = _make_fake_cargo(base / "bin-bad", stdout_text=bad_meta)

            # 1) --check-publish positive subprocess -> exit 0
            p_ok = subprocess.run(
                [sys.executable, script_path, "--repo-root", str(repo), "--check-publish", "--cargo", str(fake_ok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)
            self.assertIn("WORKSPACE_PUBLISH_OK", p_ok.stdout)

            # 2) --check-publish negative subprocess -> MUST exit non-zero (CI relies on exit code)
            p_bad = subprocess.run(
                [sys.executable, script_path, "--repo-root", str(repo), "--check-publish", "--cargo", str(fake_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_bad.returncode, 0)
            self.assertIn("A1_04_CHECK_FAIL", p_bad.stderr)
            self.assertIn("evo-bridge", p_bad.stderr)

            # 3) No check-mode flags on clean repo -> runs BOTH checks and prints both OK lines
            p_both_ok = subprocess.run(
                [sys.executable, script_path, "--repo-root", str(repo), "--cargo", str(fake_ok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(p_both_ok.returncode, 0, p_both_ok.stderr)
            self.assertIn("WORKSPACE_PUBLISH_OK", p_both_ok.stdout)
            self.assertIn("ORCHESTRATOR_DENYLIST_OK", p_both_ok.stdout)

            # 4) No check-mode flags when publish fails (denylist clean) -> MUST exit non-zero
            p_default_bad_pub = subprocess.run(
                [sys.executable, script_path, "--repo-root", str(repo), "--cargo", str(fake_bad)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_default_bad_pub.returncode, 0)
            self.assertIn("evo-bridge", p_default_bad_pub.stderr)

            # 5) No check-mode flags when denylist fails (publish clean) -> MUST exit non-zero
            bad_deny_repo = _make_clean_denylist_repo(base / "repo-bad-deny")
            (bad_deny_repo / "Cargo.toml").write_text('[workspace]\nmembers = ["a", "b"]\n', encoding="utf-8")
            (bad_deny_repo / "crates" / "rsia-checkpoint" / "src" / "lib.rs").write_text(
                'pub const BAD: &str = "orca";\n',
                encoding="utf-8",
            )
            p_default_bad_deny = subprocess.run(
                [sys.executable, script_path, "--repo-root", str(bad_deny_repo), "--cargo", str(fake_ok)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_default_bad_deny.returncode, 0)
            self.assertIn("orca", p_default_bad_deny.stderr)

            # 6) --json on failure still exits non-zero and emits ok=false
            p_json_bad = subprocess.run(
                [sys.executable, script_path, "--repo-root", str(repo), "--check-publish", "--cargo", str(fake_bad), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(p_json_bad.returncode, 0)
            parsed = json.loads(p_json_bad.stdout)
            self.assertFalse(parsed["ok"])

    def test_live_cargo_metadata_real_repo_and_synthetic_workspaces(self) -> None:
        cargo_exe = mod.find_cargo_binary()
        if cargo_exe is None:
            self.skipTest("cargo binary not installed in this environment")

        # 1) Real RSIAgent repository: all workspace members (incl. rsia-checkpoint) MUST have publish == [].
        real_res = mod.check_workspace_publish(ROOT, cargo_bin=cargo_exe, use_locked=True)
        self.assertTrue(real_res["ok"], f"real repo publish check failed: {real_res['errors']}")
        self.assertGreaterEqual(real_res["member_count"], 10)
        self.assertIn("rsia-checkpoint", real_res["checked_members"])

        # 2) Real synthetic multi-member Cargo workspaces (proves ALL members are checked, not just one Cargo.toml!).
        def _build_ws(ws_root: Path, *, member_b_publish_line: str) -> None:
            ws_root.mkdir(parents=True, exist_ok=True)
            (ws_root / "Cargo.toml").write_text(
                '[workspace]\nresolver = "2"\nmembers = ["crates/rsia-checkpoint", "crates/second-crate"]\n'
                '[workspace.package]\npublish = false\n',
                encoding="utf-8",
            )
            c1 = ws_root / "crates" / "rsia-checkpoint"
            (c1 / "src").mkdir(parents=True)
            (c1 / "Cargo.toml").write_text(
                '[package]\nname = "rsia-checkpoint"\nversion = "0.1.0"\nedition = "2021"\npublish.workspace = true\n',
                encoding="utf-8",
            )
            (c1 / "src" / "lib.rs").write_text("pub fn a() {}\n", encoding="utf-8")

            c2 = ws_root / "crates" / "second-crate"
            (c2 / "src").mkdir(parents=True)
            (c2 / "Cargo.toml").write_text(
                '[package]\nname = "second-crate"\nversion = "0.1.0"\nedition = "2021"\n'
                f"{member_b_publish_line}\n",
                encoding="utf-8",
            )
            (c2 / "src" / "lib.rs").write_text("pub fn b() {}\n", encoding="utf-8")

        with tempfile.TemporaryDirectory(prefix="rsia-a104-live-cargo-") as td:
            base = Path(td)
            ws_ok = base / "ws-ok"
            _build_ws(ws_ok, member_b_publish_line="publish.workspace = true")
            r_ok = mod.check_workspace_publish(ws_ok, cargo_bin=cargo_exe, use_locked=False)
            self.assertTrue(r_ok["ok"], r_ok["errors"])
            self.assertEqual(r_ok["checked_members"], ["rsia-checkpoint", "second-crate"])

            ws_null = base / "ws-null"
            _build_ws(ws_null, member_b_publish_line="# publish omitted -> Cargo emits publish: null")
            r_null = mod.check_workspace_publish(ws_null, cargo_bin=cargo_exe, use_locked=False)
            self.assertFalse(r_null["ok"])
            self.assertIn("second-crate", " ".join(r_null["errors"]))

            ws_reg = base / "ws-reg"
            _build_ws(ws_reg, member_b_publish_line='publish = ["crates-io"]')
            r_reg = mod.check_workspace_publish(ws_reg, cargo_bin=cargo_exe, use_locked=False)
            self.assertFalse(r_reg["ok"])
            self.assertIn("second-crate", " ".join(r_reg["errors"]))


if __name__ == "__main__":
    unittest.main()
