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

    def test_extraction_permit_scope_guard(self):
        self.assertEqual(extractor.check_extraction_permit_scope(ROOT), [])

        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "Cargo.toml").write_text(
                "[workspace]\nmembers = ['crates/evo-core', 'crates/evo-storage', 'apps/rsia']\n",
                encoding="utf-8",
            )
            (tmp / "crates/evo-core/src").mkdir(parents=True)
            (tmp / "crates/evo-storage/src").mkdir(parents=True)
            (tmp / "crates/evo-storage/tests").mkdir(parents=True)
            (tmp / "apps/rsia/src").mkdir(parents=True)
            core_toml = tmp / "crates/evo-core/Cargo.toml"
            core_toml.write_text(
                "[package]\nname = 'evo-core'\nversion = '0.1.0'\n"
                "[features]\ntest-extraction-permit = []\n",
                encoding="utf-8",
            )
            storage_toml = tmp / "crates/evo-storage/Cargo.toml"
            storage_toml.write_text(
                "[package]\nname = 'evo-storage'\nversion = '0.1.0'\n"
                "[dependencies]\nevo-core = { path = '../evo-core' }\n"
                "[dev-dependencies]\nevo-core = { path = '../evo-core', features = ['test-extraction-permit'] }\n",
                encoding="utf-8",
            )
            app_toml = tmp / "apps/rsia/Cargo.toml"
            app_toml.write_text(
                "[package]\nname = 'rsia'\nversion = '0.1.0'\n"
                "[dependencies]\nevo-core = { path = '../../crates/evo-core' }\n",
                encoding="utf-8",
            )
            (tmp / "crates/evo-core/src/extraction_permit.rs").write_text(
                "pub fn test_only_bypass_kill_switch() {}\n",
                encoding="utf-8",
            )
            (tmp / "crates/evo-storage/src/lib.rs").write_text(
                "pub fn ok() {}\n",
                encoding="utf-8",
            )
            (tmp / "crates/evo-storage/tests/memory_ingest.rs").write_text(
                "fn ok() { let _ = test_only_bypass_kill_switch(); }\n",
                encoding="utf-8",
            )
            (tmp / "apps/rsia/src/main.rs").write_text("fn main() {}\n", encoding="utf-8")

            # Positive for both rules: evo-core [features] + crate [dev-dependencies],
            # and bypass name only in extraction_permit.rs under src/ (tests/ allowed).
            self.assertEqual(extractor.check_extraction_permit_scope(tmp), [])

            # Negative for rule (a): enabling test-extraction-permit in [dependencies]
            # or in another feature fails.
            storage_toml.write_text(
                "[package]\nname = 'evo-storage'\nversion = '0.1.0'\n"
                "[dependencies]\nevo-core = { path = '../evo-core', features = ['test-extraction-permit'] }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_extraction_permit_scope(tmp))
            storage_toml.write_text(
                "[package]\nname = 'evo-storage'\nversion = '0.1.0'\n"
                "[features]\nleak = ['evo-core/test-extraction-permit']\n"
                "[dependencies]\nevo-core = { path = '../evo-core' }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_extraction_permit_scope(tmp))
            storage_toml.write_text(
                "[package]\nname = 'evo-storage'\nversion = '0.1.0'\n"
                "[dependencies]\nevo-core = { path = '../evo-core' }\n"
                "[dev-dependencies]\nevo-core = { path = '../evo-core', features = ['test-extraction-permit'] }\n",
                encoding="utf-8",
            )
            self.assertEqual(extractor.check_extraction_permit_scope(tmp), [])

            # Negative for rule (b): bypass identifier anywhere else under crates/*/src
            # or apps/*/src fails, even inside #[cfg(test)].
            storage_src = tmp / "crates/evo-storage/src/lib.rs"
            storage_src.write_text(
                "#[cfg(test)] mod tests { fn bad() { let _ = test_only_bypass_kill_switch(); } }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_extraction_permit_scope(tmp))
            storage_src.write_text("pub fn ok() {}\n", encoding="utf-8")

            app_src = tmp / "apps/rsia/src/main.rs"
            app_src.write_text(
                "fn main() { let _ = test_only_bypass_kill_switch(); }\n",
                encoding="utf-8",
            )
            self.assertTrue(extractor.check_extraction_permit_scope(tmp))
            app_src.write_text("fn main() {}\n", encoding="utf-8")
            self.assertEqual(extractor.check_extraction_permit_scope(tmp), [])

    def test_upstream_sources_validation_accepts_repo_and_refuses_mutations(self):
        self.assertEqual(extractor.check_upstream_sources(ROOT), [])
        valid_text = (ROOT / extractor.UPSTREAM_SOURCES).read_text(encoding="utf-8")

        def make_fixture(toml_text: str | None) -> Path:
            td = tempfile.TemporaryDirectory()
            self.addCleanup(td.cleanup)
            tmp = Path(td.name)
            (tmp / "crates/evo-storage/migrations").mkdir(parents=True)
            (tmp / "crates/evo-storage/src/memory").mkdir(parents=True)
            (tmp / "governance").mkdir(parents=True)
            if toml_text is not None:
                (tmp / extractor.UPSTREAM_SOURCES).write_text(toml_text, encoding="utf-8")
            return tmp

        # Baseline copied into isolated temp repo passes.
        self.assertEqual(extractor.check_upstream_sources(make_fixture(valid_text)), [])

        # Missing file fails closed.
        self.assertTrue(extractor.check_upstream_sources(make_fixture(None)))

        mutations = {
            "unknown_top_level_key": valid_text + "\nextra = 1\n",
            "missing_hy_memory": valid_text.replace('name = "Hy-Memory"', 'name = "Other"'),
            "code_copied_true": valid_text.replace("code_copied = false", "code_copied = true"),
            "unapproved_license": valid_text.replace('license = "Apache-2.0"', 'license = "GPL-3.0"'),
            "bad_commit_hex": valid_text.replace(
                'commit = "adee09a832e0791b1d1e1631cf8393af2186721a"',
                'commit = "short"',
            ),
            "bad_license_sha256": valid_text.replace(
                'license_sha256 = "cb0bf7a8bfb3d8ad32ef3f4223820ca977fa78b78828459ec30af335fb2b60dd"',
                'license_sha256 = "not-a-sha256"',
            ),
            "invalid_calendar_date": valid_text.replace(
                'commit_date = "2026-12-24"',
                'commit_date = "2026-02-30"',
            ),
            "non_https_repository": valid_text.replace(
                'repository = "https://github.com/Tencent-Hunyuan/Hy-Memory"',
                'repository = "http://github.com/Tencent-Hunyuan/Hy-Memory"',
            ),
            "missing_used_in_dir": valid_text.replace(
                '"crates/evo-storage/src/memory/"',
                '"crates/evo-storage/src/missing/"',
            ),
            "traversal_in_used_in": valid_text.replace(
                '"crates/evo-storage/src/memory/"',
                '"../outside/"',
            ),
            "traversal_in_mechanism_path": valid_text.replace(
                'path = "hy_memory/coding/preproc.py"',
                'path = "../escape.py"',
            ),
            "bad_mechanism_blob": valid_text.replace(
                'blob = "260bd714099bd6dc8205c457f5fcc0d3c1977ecd"',
                'blob = "ABCDEF"',
            ),
            "empty_taken": valid_text.replace(
                'taken = "A thread of numbered rounds, each with its patch."',
                'taken = "   "',
            ),
            "empty_differs": valid_text.replace(
                'differs = "Upstream shortens tool results and passes them to a model. Here no model is called."',
                'differs = ""',
            ),
            "wrong_anchor": valid_text.replace('anchor = "plan2:AM-18"', 'anchor = "plan2:AM-99"'),
            "syntactically_valid_commit_drift": valid_text.replace(
                'commit = "adee09a832e0791b1d1e1631cf8393af2186721a"',
                'commit = "1111111111111111111111111111111111111111"',
            ),
            "syntactically_valid_first_public_commit_drift": valid_text.replace(
                'first_public_commit = "fba347ad8d04eefbc51a466fa4cbd7d4e1936109"',
                'first_public_commit = "2222222222222222222222222222222222222222"',
            ),
            "syntactically_valid_license_blob_drift": valid_text.replace(
                'license_blob = "fbcfb3ce24c5eed11aebe84a37f4480bb9834c4e"',
                'license_blob = "3333333333333333333333333333333333333333"',
            ),
            "syntactically_valid_license_sha256_drift": valid_text.replace(
                'license_sha256 = "cb0bf7a8bfb3d8ad32ef3f4223820ca977fa78b78828459ec30af335fb2b60dd"',
                'license_sha256 = "4444444444444444444444444444444444444444444444444444444444444444"',
            ),
            "syntactically_valid_mechanism_blob_drift": valid_text.replace(
                'blob = "260bd714099bd6dc8205c457f5fcc0d3c1977ecd"',
                'blob = "5555555555555555555555555555555555555555"',
            ),
            "deleted_mechanism_entry": valid_text.split('[[source.mechanism]]\nname = "word matching"')[0],
            "deleted_mechanism_path": valid_text.replace(
                '  { path = "hy_memory/coding/extractor.py", blob = "db168e00880c171a7745f56aa36507f56157ed40" },\n',
                "",
            ),
            "unpinned_extra_source": valid_text
            + '\n[[source]]\nname = "Extra"\nrepository = "https://github.com/org/extra"\n'
            + 'commit = "1111111111111111111111111111111111111111"\ncommit_date = "2026-12-24"\n'
            + 'first_public_commit = "1111111111111111111111111111111111111111"\n'
            + 'license = "MIT"\nlicense_file = "LICENSE"\n'
            + 'license_blob = "2222222222222222222222222222222222222222"\n'
            + 'license_sha256 = "3333333333333333333333333333333333333333333333333333333333333333"\n'
            + 'notice_file = ""\ncode_copied = false\nused_in = ["crates/evo-storage/src/memory/"]\n'
            + 'anchor = "plan2:AM-18"\n[[source.mechanism]]\nname = "m"\n'
            + 'paths = [{ path = "a.py", blob = "4444444444444444444444444444444444444444" }]\n'
            + 'taken = "t"\ndiffers = "d"\n',
        }
        for label, broken in mutations.items():
            with self.subTest(mutation=label):
                errs = extractor.check_upstream_sources(make_fixture(broken))
                self.assertTrue(errs, f"expected refusal for {label}")


if __name__ == "__main__":
    unittest.main()
