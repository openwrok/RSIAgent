import tomllib
import unittest
from pathlib import Path

import check_memory_extractor as extractor

ROOT = Path(__file__).resolve().parents[1]


def rules():
    return tomllib.loads((ROOT / extractor.RULES).read_text(encoding="utf-8"))


class MemoryExtractorTests(unittest.TestCase):
    def test_rules_agree_with_every_vector(self):
        self.assertEqual(extractor.check(ROOT), [])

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


if __name__ == "__main__":
    unittest.main()
