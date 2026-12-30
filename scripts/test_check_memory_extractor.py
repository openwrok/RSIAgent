import tempfile
import tomllib
import unittest
from pathlib import Path

import check_memory_extractor as extractor

ROOT = Path(__file__).resolve().parents[1]


def rules():
    return tomllib.loads((ROOT / extractor.RULES).read_text(encoding="utf-8"))


def _make_minimal_repo(tmp: Path) -> None:
    (tmp / "Cargo.toml").write_text("[workspace]\nmembers = ['crates/evo-engine', 'crates/evo-http']\n", encoding="utf-8")
    (tmp / "crates/evo-engine/src/memory_extract").mkdir(parents=True)
    (tmp / "crates/evo-http/src").mkdir(parents=True)
    (tmp / "crates/evo-engine/Cargo.toml").write_text(
        "[package]\nname = 'evo-engine'\nversion = '0.1.0'\n[features]\ndefault = []\ntest-admit-policy = []\n",
        encoding="utf-8",
    )
    (tmp / "crates/evo-http/Cargo.toml").write_text(
        "[package]\nname = 'evo-http'\nversion = '0.1.0'\n[dependencies]\nevo-engine = { path = '../evo-engine' }\n",
        encoding="utf-8",
    )
    (tmp / "crates/evo-engine/src/memory_extract/admit.rs").write_text(
        '#[cfg(feature = "test-admit-policy")]\n#[derive(Clone, Copy)]\npub struct AdmitPolicy { pub reject_locators: bool }\n',
        encoding="utf-8",
    )
    (tmp / "crates/evo-http/src/lib.rs").write_text(
        "// Mentioning AdmitPolicy only in a comment is harmless.\npub fn ok() {}\n",
        encoding="utf-8",
    )


class MemoryExtractorTests(unittest.TestCase):
    def test_rules_agree_with_every_vector(self):
        self.assertEqual(extractor.check(ROOT), [])

    def test_admission_ordinary_followers_validation(self):
        self.assertEqual(extractor.check_admission_word_list(rules()), [])
        self.assertTrue(extractor.check_admission_word_list({}))
        self.assertTrue(
            extractor.check_admission_word_list(
                {"admission": {"secret_word_ordinary_followers": []}}
            )
        )
        self.assertTrue(
            extractor.check_admission_word_list(
                {"admission": {"secret_word_ordinary_followers": ["field", "field"]}}
            )
        )
        self.assertTrue(
            extractor.check_admission_word_list(
                {"admission": {"secret_word_ordinary_followers": ["hunter2"]}}
            )
        )

    def test_engine_specific_syntax_is_refused(self):
        for pattern in (r"\d+", r"\s", r"a.b", r"(?<=x)y", r"(?=y)", r"(?i)a",
                        r"a++", r"a{,3}", r"[[:digit:]]", r"[a&&b]", r"a\Z", r"a\z",
                        r"\<a", r"(a)\1"):
            with self.subTest(pattern=pattern), self.assertRaises(ValueError):
                extractor.portable(pattern)

    def test_a_previous_character_may_belong_to_the_previous_match(self):
        self.assertEqual(
            extractor.normalize(rules(), "command",
                                "2026-01-02T03:04Z2026-01-02T03:04"),
            "<ts><ts>",
        )

    def test_admit_policy_scope_guard_accepts_clean_repo_and_rejects_leaks(self):
        self.assertEqual(extractor.check_admit_policy_scope(ROOT), [])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _make_minimal_repo(tmp)
            self.assertEqual(extractor.check_admit_policy_scope(tmp), [])

            # Production crate referencing AdmitPolicy fails.
            http_lib = tmp / "crates/evo-http/src/lib.rs"
            http_lib.write_text("use evo_engine::memory_extract::admit::AdmitPolicy;\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            http_lib.write_text("/* block comment */ pub fn f() { let _ = extract_with_policy; }\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            # Production code outside memory_extract calling or importing `extract` fails.
            for bad_extract in (
                "pub fn f() { let _ = extract(&[], None); }\n",
                "use evo_engine::memory_extract::candidates::extract;\n",
                "use evo_engine::memory_extract::candidates::{Candidate, extract};\n",
                "pub fn f() { let _ = evo_engine::memory_extract::candidates::extract(&[], None); }\n",
            ):
                http_lib.write_text(bad_extract, encoding="utf-8")
                self.assertTrue(extractor.check_admit_policy_scope(tmp), bad_extract)
            # `#[cfg(test)]` calling `extract` outside memory_extract is allowed.
            http_lib.write_text(
                "#[cfg(test)] mod tests { fn t() { let _ = evo_engine::memory_extract::candidates::extract(&[], None); } }\n",
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_admit_policy_scope(tmp), [])
            http_lib.write_text("pub fn ok() {}\n", encoding="utf-8")
            self.assertEqual(extractor.check_admit_policy_scope(tmp), [])

            # Ungated `pub fn extract` inside memory_extract fails.
            cand_rs = tmp / "crates/evo-engine/src/memory_extract/candidates.rs"
            cand_rs.write_text("pub fn extract() {}\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            cand_rs.write_text(
                '#[cfg(feature = "test-admit-policy")]\npub fn extract() {}\n',
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_admit_policy_scope(tmp), [])
            cand_rs.unlink()

            # Enabling test-admit-policy in default features or dependencies fails.
            eng_toml = tmp / "crates/evo-engine/Cargo.toml"
            eng_toml.write_text(
                "[package]\nname = 'evo-engine'\nversion = '0.1.0'\n[features]\ndefault = ['test-admit-policy']\ntest-admit-policy = []\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            eng_toml.write_text(
                "[package]\nname = 'evo-engine'\nversion = '0.1.0'\n[features]\ndefault = []\ntest-admit-policy = []\n",
                encoding="utf-8",
            )
            http_toml = tmp / "crates/evo-http/Cargo.toml"
            http_toml.write_text(
                "[package]\nname = 'evo-http'\nversion = '0.1.0'\n[dependencies]\nevo-engine = { path = '../evo-engine', features = ['test-admit-policy'] }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            http_toml.write_text(
                "[package]\nname = 'evo-http'\nversion = '0.1.0'\n[dependencies]\nevo-engine = { path = '../evo-engine' }\n",
                encoding="utf-8",
            )

            # Ungated public AdmitPolicy or non-test `reject_locators: false` fails.
            admit_rs = tmp / "crates/evo-engine/src/memory_extract/admit.rs"
            admit_rs.write_text("pub struct AdmitPolicy { pub reject_locators: bool }\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            admit_rs.write_text(
                '#[cfg(feature = "test-admit-policy")]\npub struct AdmitPolicy { pub reject_locators: bool }\n'
                "fn bad() -> AdmitPolicy { AdmitPolicy { reject_locators: false } }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_admit_policy_scope(tmp))

            # `!true` or arbitrary non-`true` field initializer fails.
            admit_rs.write_text(
                '#[cfg(feature = "test-admit-policy")]\npub struct AdmitPolicy { pub reject_locators: bool }\n'
                "fn bad() -> AdmitPolicy { AdmitPolicy { reject_locators: !true } }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_admit_policy_scope(tmp))

            # Mutating fields after starting from `AdmitPolicy::STRICT` fails.
            for mutated in (
                "fn bad() -> AdmitPolicy { let mut p = AdmitPolicy::STRICT; p.reject_locators = false; p }\n",
                "fn bad(p: &mut AdmitPolicy) { p.reject_instructions = !true; }\n",
                "fn bad(p: &mut AdmitPolicy) { let r = &mut p.reject_locators; *r = false; }\n",
                "fn bad(flag: bool) -> AdmitPolicy { AdmitPolicy { reject_locators: flag, ..AdmitPolicy::STRICT } }\n",
            ):
                admit_rs.write_text(
                    '#[cfg(feature = "test-admit-policy")]\npub struct AdmitPolicy { pub reject_locators: bool, pub reject_instructions: bool }\n'
                    + mutated,
                    encoding="utf-8",
                )
                self.assertTrue(extractor.check_admit_policy_scope(tmp), mutated)

            # Restore clean admit.rs, then verify `build.rs` and non-`src` `.rs` files are scanned.
            admit_rs.write_text(
                '#[cfg(feature = "test-admit-policy")]\n#[derive(Clone, Copy)]\npub struct AdmitPolicy { pub reject_locators: bool }\n',
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_admit_policy_scope(tmp), [])

            build_rs = tmp / "crates/evo-http/build.rs"
            build_rs.write_text("fn main() { let _ = \"test-admit-policy\"; }\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            build_rs.unlink()

            example_rs = tmp / "crates/evo-http/examples/demo.rs"
            example_rs.parent.mkdir(parents=True, exist_ok=True)
            example_rs.write_text("use evo_engine::memory_extract::admit::AdmitPolicy;\nfn main() {}\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            example_rs.unlink()

            bench_rs = tmp / "crates/evo-engine/benches/perf.rs"
            bench_rs.parent.mkdir(parents=True, exist_ok=True)
            bench_rs.write_text("fn main() { let _ = extract_with_policy; }\n", encoding="utf-8")
            self.assertTrue(extractor.check_admit_policy_scope(tmp))
            bench_rs.unlink()
            self.assertEqual(extractor.check_admit_policy_scope(tmp), [])

    def test_ingest_write_single_entry_guard(self):
        self.assertEqual(extractor.check_ingest_write_scope(ROOT), [])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            _make_minimal_repo(tmp)
            ingest_def = tmp / "crates/evo-storage/src/memory/ingest.rs"
            ingest_def.parent.mkdir(parents=True, exist_ok=True)
            ingest_def.write_text(
                "impl Session { pub async fn ingest_memory_trace(&mut self) {} }\n",
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_ingest_write_scope(tmp), [])

            # Calling ingest_memory_trace from any other production file fails.
            http_lib = tmp / "crates/evo-http/src/lib.rs"
            http_lib.write_text(
                "pub async fn bad(s: &mut Session) { s.ingest_memory_trace().await; }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_ingest_write_scope(tmp))

            # Calling it inside #[cfg(test)] or integration tests/ is allowed.
            http_lib.write_text(
                "#[cfg(test)] mod tests { async fn ok(s: &mut Session) { s.ingest_memory_trace().await; } }\n",
                encoding="utf-8",
            )
            integ_test = tmp / "crates/evo-storage/tests/memory_ingest.rs"
            integ_test.parent.mkdir(parents=True, exist_ok=True)
            integ_test.write_text(
                "async fn ok(s: &mut Session) { s.ingest_memory_trace().await; }\n",
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_ingest_write_scope(tmp), [])

            # Single gated entry without extract_if_enabled / EXTRACTION_RULES_FINAL check fails.
            entry = tmp / "crates/evo-engine/src/memory_ingest.rs"
            entry.write_text(
                "pub async fn ingest(s: &mut Session) { s.ingest_memory_trace().await; }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_ingest_write_scope(tmp))

            # Single gated entry with extract_if_enabled and one call passes.
            entry.write_text(
                "pub async fn ingest(s: &mut Session) {\n"
                "    let _ = extract_if_enabled(true, &[], None);\n"
                "    s.ingest_memory_trace().await;\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_ingest_write_scope(tmp), [])

            # Second call inside the single gated entry fails.
            entry.write_text(
                "pub async fn ingest(s: &mut Session) {\n"
                "    let _ = extract_if_enabled(true, &[], None);\n"
                "    s.ingest_memory_trace().await;\n"
                "    s.ingest_memory_trace().await;\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_ingest_write_scope(tmp))

            # Second reference inside ingest.rs production code fails.
            entry.unlink()
            ingest_def.write_text(
                "impl Session {\n"
                "    pub async fn ingest_memory_trace(&mut self) {}\n"
                "    pub async fn wrapper(&mut self) { self.ingest_memory_trace().await; }\n"
                "}\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_ingest_write_scope(tmp))


if __name__ == "__main__":
    unittest.main()
