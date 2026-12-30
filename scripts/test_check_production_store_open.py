#!/usr/bin/env python3
"""Mutation checks for the closed production writer inventory."""
from __future__ import annotations
import sys
import tempfile
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_production_store_open import check_tree, lexical_code

ROOT = Path(__file__).resolve().parents[1]


class ProductionOpenTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="rsia-writer-inventory-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for relative in (
            "apps/rsia/src/main.rs",
            "crates/evo-engine/src/bin/formal_local_host.rs",
            "crates/evo-engine/src/formal_authority.rs",
            "crates/evo-engine/src/data_directory_lock.rs",
            "crates/evo-storage/src/lib.rs",
            "crates/evo-storage/src/upgrade_snapshot.rs",
            "apps/rsia-bench/src/capacity.rs",
        ):
            path = self.root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text((ROOT / relative).read_text())
        self.formal = self.root / "crates/evo-engine/src/bin/formal_local_host.rs"
        self.authority = self.root / "crates/evo-engine/src/formal_authority.rs"
        self.assertEqual(check_tree(self.root), [])

    def mutate(self, old, new):
        text = self.formal.read_text()
        self.assertIn(old, text)
        self.formal.write_text(text.replace(old, new, 1))

    def extra(self, text):
        path = self.root / "crates/evo-engine/src/extra.rs"
        path.unlink(missing_ok=True)
        self.assertEqual(check_tree(self.root), [])
        path.write_text(text)

    def test_benchmark_opens_only_its_own_temporary_database(self):
        path = self.root / "apps/rsia-bench/src/capacity.rs"
        original = path.read_text()
        for old, new in (
            ('Store::open(&directory.path().join("rsia.sqlite3"))', "Store::open(std::path::Path::new(&data))"),
            ("tempfile::tempdir().map_err(failed)?", "existing_directory()?"),
            ("async fn fresh_store()", "async fn other_store()"),
        ):
            with self.subTest(old=old):
                self.assertIn(old, original)
                path.write_text(original.replace(old, new, 1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)
                self.assertEqual(check_tree(self.root), [])

    def test_benchmark_opens_no_second_database(self):
        path = self.root / "apps/rsia-bench/src/capacity.rs"
        original = path.read_text()
        again = 'Store::open(&directory.path().join("rsia.sqlite3")).await?;'
        self.assertEqual(original.count(again), 1)
        for text in (
            original.replace(again, again + "\n    let other = " + again),
            original + "\nasync fn other() { let directory = fresh_store().await?.0; let store = " + again + " }\n",
        ):
            path.write_text(text)
            self.assertTrue(check_tree(self.root))
        path.write_text(original)
        self.assertEqual(check_tree(self.root), [])

    def test_benchmark_commented_out_temp_open_cannot_mask_real_database(self):
        path = self.root / "apps/rsia-bench/src/capacity.rs"
        original = path.read_text()
        temp_lines = (
            '    let directory = tempfile::tempdir().map_err(failed)?;\n'
            '    let store = Store::open(&directory.path().join("rsia.sqlite3")).await?;'
        )
        self.assertIn(temp_lines, original)
        real_open = (
            '    let directory = tempfile::tempdir().map_err(failed)?;\n'
            '    let store = Store::open(std::path::Path::new("/var/lib/rsia/rsia.sqlite3")).await?;'
        )
        variants = (
            ("block_comment", f"    /*\n{temp_lines}\n    */\n{real_open}"),
            (
                "line_comments",
                "\n".join(f"    // {line.strip()}" for line in temp_lines.splitlines())
                + f"\n{real_open}",
            ),
            (
                "string_literal",
                '    let _decoy = r#"let directory = tempfile::tempdir().map_err(failed)?; let store = Store::open(&directory.path().join("rsia.sqlite3")).await?;"#;\n'
                + real_open,
            ),
        )
        for label, replacement in variants:
            with self.subTest(variant=label):
                path.write_text(original.replace(temp_lines, replacement, 1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)
                self.assertEqual(check_tree(self.root), [])

    def test_current_production_tree_is_registered(self):
        self.assertEqual(check_tree(ROOT), [])

    def test_new_unregistered_production_writer_is_rejected(self):
        self.extra("async fn rogue() { Store::open(path).await; }")
        self.assertTrue(check_tree(self.root))

    def test_renamed_import_and_type_aliases_are_rejected(self):
        for source in ("use evo_storage::Store as Hidden; async fn rogue() { Hidden::open(path).await; }", "type Hidden = evo_storage::Store; async fn rogue() { Hidden::open(path).await; }", "type First = Store; type Hidden = First; async fn rogue() { Hidden::open(path).await; }"):
            with self.subTest(source=source):
                self.extra(source)
                self.assertTrue(check_tree(self.root))

    def test_alias_reexport_across_source_files_is_rejected(self):
        self.extra("pub use evo_storage::Store as Hidden;")
        other = self.root / "apps/rsia/src/extra.rs"
        other.write_text("use evo_engine::extra::Hidden; async fn rogue() { Hidden::open(path).await; }")
        self.assertTrue(check_tree(self.root))

    def test_function_reference_and_qualified_type_are_rejected(self):
        for source in ("fn rogue() { let open = Store::open; }", "async fn rogue() { <Store>::open(path).await; }"):
            with self.subTest(source=source):
                self.extra(source)
                self.assertTrue(check_tree(self.root))

    def test_test_items_comments_and_literals_do_not_create_writers(self):
        self.extra("""// Store::open(path)
/* nested /* Store::open(x) */ comment */
const TEXT: &str = r###"Store::open(path) { }"###;
const C: char = '{';
#[cfg(test)] mod tests { fn fixture() { Store::open(path); } }
#[cfg(test)] async fn fixture() { Store::open(path).await; }
""")
        self.assertEqual(check_tree(self.root), [])

    def mutate_authority_paths(self, variants):
        for path, old, new in variants:
            with self.subTest(path=path.name,old=old):
                self.assertEqual(check_tree(self.root), [])
                original=path.read_text()
                self.assertIn(old,original)
                start=original.index("pub async fn serve_owned") if path==self.authority else 0
                self.assertIn(old,original[start:])
                path.write_text(original[:start]+original[start:].replace(old,new,1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)

    def test_missing_guard_is_rejected(self):
        self.mutate_authority_paths([(self.authority,"mount_gate(&database, None)","other_gate(&database, None)")])

    def test_guard_on_another_directory_is_rejected(self):
        self.mutate_authority_paths([(self.authority,"mount_gate(&database, None)","mount_gate(&another_database, None)")])

    def test_early_guard_drop_is_rejected(self):
        self.mutate_authority_paths([(self.authority,"let store = Store::open","drop(data_lock); let store = Store::open")])

    def test_guard_hidden_in_inner_scope_is_rejected(self):
        for path,token in [(self.authority,"let (data_lock, gate)")]:
            self.assertEqual(check_tree(self.root), [])
            original=path.read_text();self.assertIn(token,original)
            start=original.index("pub async fn serve_owned") if path==self.authority else 0
            changed=original[start:].replace(token,"{ "+token,1)
            self.assertIn("let store = Store::open",changed)
            path.write_text(original[:start]+changed.replace("let store = Store::open","} let store = Store::open",1))
            self.assertTrue(check_tree(self.root));path.write_text(original)

    def test_early_authority_socket_is_rejected(self):
        self.mutate_authority_paths([(self.authority,"let service =","let listener = tokio::net::UnixListener::bind(path); let service ="),
            (self.formal,"    evo_engine::formal_authority::PrincipalAuthorityService::serve_owned(","    let listener = tokio::net::UnixListener::bind(socket); evo_engine::formal_authority::PrincipalAuthorityService::serve_owned(")])

    def test_missing_admission_and_store_close_are_rejected(self):
        self.mutate_authority_paths([(self.authority,old,new)
            for old,new in (("gate.admit()","gate.skip()"),("store.close().await","store.skip().await"))])

    def test_formal_local_host_direct_store_open_and_mount_gate_are_rejected(self):
        original = self.formal.read_text()
        for snippet in (
            "\nasync fn rogue_open(p: &std::path::Path) { let _ = evo_storage::Store::open(p).await; }\n",
            "\nasync fn rogue_mount(p: &std::path::Path) { let _ = evo_engine::data_directory_lock::mount_gate(p, None).await; }\n",
        ):
            with self.subTest(snippet=snippet.strip()):
                self.formal.write_text(original + snippet)
                self.assertTrue(check_tree(self.root))
                self.formal.write_text(original)
                self.assertEqual(check_tree(self.root), [])
        authority_orig = self.authority.read_text()
        self.authority.write_text(authority_orig.replace("let store = Store::open(&database).await?;", "let store = other_open(&database).await?;", 1))
        self.assertTrue(check_tree(self.root))
        self.authority.write_text(authority_orig)
        self.assertEqual(check_tree(self.root), [])

    def test_cli_output_reports_dynamic_sites_count(self):
        import subprocess
        from check_production_store_open import SITES
        self.assertNotIn(("crates/evo-engine/src/bin/formal_local_host.rs", "run"), SITES)
        completed = subprocess.run(
            [sys.executable, str(ROOT / "scripts/check_production_store_open.py"), "--repo-root", str(ROOT)],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(
            completed.stdout.strip(),
            f"PRODUCTION_STORE_OPEN_OK sites={len(SITES)} shared_lock=true",
        )

    def test_alternative_lock_identity_is_rejected(self):
        path = self.root / "crates/evo-engine/src/data_directory_lock.rs"
        original = path.read_text()
        for old, new in (("directory.join(DATA_LOCK_FILE)", "directory.join(OTHER_LOCK_FILE)"), (".truncate(false)", ".truncate(true)")):
            with self.subTest(old=old):
                path.write_text(original)
                self.assertEqual(check_tree(self.root), [])
                self.assertIn(old, original)
                path.write_text(original.replace(old, new, 1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)
        path.write_text(original)

    def test_cli_extra_bootstrap_caller_is_rejected(self):
        path = self.root / "apps/rsia/src/main.rs"
        path.write_text(path.read_text() + "\nasync fn rogue() { bootstrap(&data, &namespace).await; }\n")
        self.assertTrue(check_tree(self.root))

    def test_failed_open_without_awaited_pool_close_is_rejected(self):
        path = self.root / "crates/evo-storage/src/lib.rs"
        original = path.read_text()
        for old, new in (("pool.close().await;", "drop(pool);"), (".connect_lazy_with(opts)", ".connect_with(opts).await?")):
            with self.subTest(old=old):
                path.write_text(original)
                self.assertEqual(check_tree(self.root), [])
                self.assertIn(old, original)
                path.write_text(original.replace(old, new, 1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)
        path.write_text(original)

    def test_broken_lexical_input_is_rejected(self):
        self.extra('/* unclosed comment')
        self.assertTrue(check_tree(self.root))
        for text in ('"unclosed', 'r##"unclosed'):
            with self.subTest(text=text), self.assertRaises(ValueError):
                lexical_code(text)

    def test_unregistered_open_upgrade_database_caller_and_alias_rejected(self):
        for source in (
            "async fn rogue() { evo_storage::upgrade_snapshot::open_upgrade_database(p).await; }",
            "use evo_storage::upgrade_snapshot::open_upgrade_database as hidden_open;\nasync fn rogue() { hidden_open(p).await; }",
            "fn rogue() { let f = open_upgrade_database; }",
        ):
            with self.subTest(source=source):
                self.extra(source)
                self.assertTrue(check_tree(self.root))

    def test_upgrade_snapshot_missing_gate_early_drop_or_missing_close_rejected(self):
        path = self.root / "apps/rsia/src/main.rs"
        original = path.read_text()
        start = original.index("async fn upgrade_snapshot(")
        for old, new in (
            ("mount_gate(&db_path, None)", "other_gate(&db_path, None)"),
            ("let mut handle =", "drop(_data_lock); let mut handle ="),
            ("handle.close().await", "drop(handle)"),
        ):
            with self.subTest(old=old):
                path.write_text(original)
                self.assertEqual(check_tree(self.root), [])
                self.assertIn(old, original[start:])
                path.write_text(original[:start] + original[start:].replace(old, new, 1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)
        path.write_text(original)

    def test_open_upgrade_database_cannot_create_or_migrate(self):
        path = self.root / "crates/evo-storage/src/upgrade_snapshot.rs"
        original = path.read_text()
        start = original.index("pub async fn open_upgrade_database(")
        for old, new in (
            (".create_if_missing(false)", ".create_if_missing(true)"),
            (".read_only(true)", ".read_only(false)"),
            ("let mut conn = opts", "let _ = sqlx::migrate!(); let mut conn = opts"),
        ):
            with self.subTest(old=old):
                path.write_text(original)
                self.assertEqual(check_tree(self.root), [])
                self.assertIn(old, original[start:])
                path.write_text(original[:start] + original[start:].replace(old, new, 1))
                self.assertTrue(check_tree(self.root))
                path.write_text(original)
        path.write_text(original)


if __name__ == "__main__": unittest.main()
