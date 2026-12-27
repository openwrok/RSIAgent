#!/usr/bin/env python3
"""Unit tests for check_plan_text.py. All documents and configs are made up; the git repository is temporary."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_plan_text as c  # noqa: E402

PLAN_A = """# 样稿甲
## 一、水果

**Q-1　苹果**

1. 洗。
2. 切。

| AA-1 | 香蕉 |
"""
PLAN_B = """# 样稿乙
## 1. 梨

- 第一步。

| T1-01 | 尝一尝 |
"""
# Ten blank lines first: only line numbers of two digits or more are read.
BASE_TEXT = "# 假旧文\n" + "\n" * 10 + "## 1. 桃\n桃子是圆的。\n核在中间。\n## 2. 李\n李子很酸。\n"
CONFIG = r'''
[labels]
first = "甲"
second = "乙"
base = "旧"
base_column = ["旧", "出处"]
columns = { "乙处" = "乙" }

[families]
numbered = ["AA", "Q"]
acceptance = ["T1"]
decision = "Q"
row_item = ["AA"]
extra_patterns = ["Z\\d\\d"]

[words]
pointer = ["如前所述"]
banned = ["大概", "好像"]
banned_skip = { "好像" = ["好像章"] }
single = [ { char = "须", why = "made-up rule", skip = ["胡须"] } ]
listing = { char = "类", why = "made-up rule", before_skip = "种人", after_skip = "型别", after_text_skip = ["推"] }

[[retired]]
name = "旧瓜名"
pattern = "OLDMELON-\\d+"
'''
CODES = """[[codes]]
code = "fruit_rotten"
[codes.details]
state = ["half_ripe"]
"""
CODES_EXC = """[[exceptions]]
name = "basket_full"
reason = "made-up reason"
"""


class Base(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.repo = os.path.join(self.dir, "repo")
        os.makedirs(os.path.join(self.repo, "src"))
        self.write("repo/src/kiwi.rs", "fn a() {}\nfn b() {}\nfn c() {}\n")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@invalid",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@invalid",
                   GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for args in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
            subprocess.run(["git", "-C", self.repo, *args], check=True, env=env, capture_output=True)

    def write(self, name, text):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def argv(self, add_a="", add_b="", exceptions=None):
        args = [self.write("a.md", PLAN_A + add_a), self.write("b.md", PLAN_B + add_b), self.write("base.md", BASE_TEXT),
                "--config", self.write("config.toml", CONFIG),
                "--repo", self.repo, "--baseline", "HEAD",
                "--error-codes", self.write("codes.toml", CODES),
                "--error-code-exceptions", self.write("exc.toml", CODES_EXC)]
        if exceptions is not None:
            args += ["--exceptions", self.write("e.json", json.dumps({"exceptions": exceptions}))]
        return args

    def main(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = c.main(args)
        return code, out.getvalue(), err.getvalue()

    def check(self, add_a="", add_b="", exceptions=None):
        out = self.dir + "/out.json"
        with contextlib.redirect_stdout(io.StringIO()):
            code = c.main(self.argv(add_a, add_b, exceptions) + ["--json", out])
        with open(out, encoding="utf-8") as fh:
            return code, json.load(fh)

    def rules(self, add_a="", add_b=""):
        return [(h["rule"], h["token"]) for h in self.check(add_a, add_b)[1]["hits"]]


class Rules(Base):
    def test_clean_input_exits_zero(self):
        code, result = self.check()
        self.assertEqual((code, result["hits"]), (0, []))

    def test_r1_pointer_words(self):
        self.assertEqual(self.rules("西瓜部分如前所述。\n"), [("R1", "如前所述")])

    def test_r2_undefined_number_and_item(self):
        self.assertEqual(self.rules("见 AA-9。\n"), [("R2", "AA-9")])
        self.assertEqual(self.rules("见 Z07。\n"), [("R2", "Z07")])
        self.assertEqual(self.rules("按 Q-1 第 2 项。\n"), [])
        self.assertEqual([r for r, _ in self.rules("按 Q-1 第 7 项。\n")], ["R2"])

    def test_r3_section_and_line(self):
        self.assertEqual(self.rules("见 乙 §1 与 旧 §1（L13）。\n"), [])
        self.assertEqual(self.rules("见 乙 §9。\n"), [("R3", "§9")])
        self.assertEqual(self.rules("见 旧 §1（L16）。\n"), [("R3", "§1 L16")])
        self.assertEqual(self.rules("见 旧 L99。\n"), [("R3", "L99")])
        self.assertEqual(self.rules("旧 L13“桃子是方的”。\n"), [("R3", "L13")])
        self.assertEqual(self.rules("\n| 旧出处 |\n|---|\n| §2 |\n"), [])
        self.assertEqual(self.rules("\n| 乙处 |\n|---|\n| §2 |\n"), [("R3", "§2")])

    def test_r4_words_and_exclusions(self):
        self.assertEqual(self.rules("好像章，胡须，种类，人类，类型，类别，类推。\n"), [])
        self.assertEqual(self.rules("大概三个。\n"), [("R4", "大概")])
        self.assertEqual(self.rules("香蕉须剥皮。\n"), [("R4", "须")])
        self.assertEqual(self.rules("苹果、梨类水果。\n"), [("R4", "类")])

    def test_r5_acceptance_needs_row_in_second(self):
        self.assertEqual(self.rules("验收 T1-01。\n"), [])
        self.assertIn(("R5", "T1-02"), self.rules("验收 T1-02。\n"))

    def test_r6_file_and_line(self):
        self.assertEqual(self.rules("见 `src/kiwi.rs:2`。\n"), [])
        self.assertEqual(self.rules("见 `src/kiwi.rs:9`。\n"), [("R6", "src/kiwi.rs:9-9")])
        self.assertEqual(self.rules("见 `src/mango.rs:1`。\n"), [("R6", "src/mango.rs:1")])

    def test_r7_retired_wording(self):
        self.assertEqual(self.rules("旧编号 OLDMELON-7。\n"), [("R7", "OLDMELON-7")])

    def test_r8_error_codes(self):
        self.assertEqual(self.rules(add_b="返回 `fruit_rotten`、`basket_full` 或 `half_ripe`。\n"), [])
        self.assertEqual(self.rules(add_b="返回 `melon_cracked`。\n"), [("R8", "melon_cracked")])

    def test_hit_reports_file_line_excerpt(self):
        hit = self.check(add_b="这里如前所述。\n")[1]["hits"][0]
        self.assertEqual((hit["file"], hit["line"]), ("乙", PLAN_B.count("\n") + 1))
        self.assertIn("这里如前", hit["excerpt"])


class Exceptions(Base):
    LINE = "草稿里曾写如前所述。"

    def entry(self, **kw):
        e = {"rule": "R1", "file": "甲", "sha256": c.sha(self.LINE), "reason": "history", "tokens": ["如前所述"]}
        e.update(kw)
        return e

    def test_exception_excuses_exact_line_only(self):
        code, result = self.check(self.LINE + "\n", exceptions=[self.entry()])
        self.assertEqual((code, len(result["excused"])), (0, 1))
        code, result = self.check(self.LINE + "改过\n", exceptions=[self.entry()])
        self.assertEqual(code, 1)
        self.assertEqual(sorted(h["rule"] for h in result["hits"]), ["R0", "R1"])

    def test_exception_is_scoped_to_rule_file_token(self):
        for kw in ({"rule": "R7"}, {"file": "乙"}, {"tokens": ["别的"]}):
            code, result = self.check(self.LINE + "\n", exceptions=[self.entry(**kw)])
            self.assertEqual(code, 1, kw)
            self.assertIn("R1", [h["rule"] for h in result["hits"]])

    def test_exception_without_reason_is_rejected(self):
        code, result = self.check(self.LINE + "\n", exceptions=[self.entry(reason=" ")])
        self.assertEqual(code, 1)
        self.assertEqual(sorted(h["rule"] for h in result["hits"]), ["R0", "R1"])

    def test_usage_error_exit_two(self):
        args = self.argv()
        args[args.index("--baseline") + 1] = "no-such-rev"
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(c.main(args), 2)


class Evasions(Base):
    def test_full_width_forms(self):
        for text, rule, token in (("见 AA－9。\n", "R2", "AA-9"), ("见 ＡＡ-9。\n", "R2", "AA-9"),
                                  ("旧编号 OLDMELON－7。\n", "R7", "OLDMELON-7")):
            self.assertEqual(self.rules(text), [(rule, token)], text)

    def test_range_written_without_the_prefix(self):
        self.assertEqual(self.rules("见 AA-1～9。\n"), [("R2", "AA-9")])
        self.assertEqual(self.rules("验收 T1-01～09。\n"), [("R5", "T1-09")])
        self.assertEqual(self.rules("见 乙 §1～9。\n"), [("R3", "§9")])
        self.assertEqual(self.rules("见 `src/kiwi.rs:2～9`。\n"), [("R6", "src/kiwi.rs:2-9")])

    def test_chinese_numeral_item(self):
        self.assertEqual(self.rules("按 Q-1 第二项。\n"), [])
        self.assertEqual([r for r, _ in self.rules("按 Q-1 第十二项。\n")], ["R2"])

    def test_long_line_number_colon_and_extension(self):
        self.assertEqual(self.rules("见 旧 L12345。\n"), [("R3", "L12345")])
        self.assertEqual(self.rules("见 `src/kiwi.rs：9`。\n"), [("R6", "src/kiwi.rs:9-9")])
        self.assertEqual(self.rules("见 `src/kiwi.c:9`。\n"), [("R6", "src/kiwi.c:9")])

    def test_mention_at_line_start_is_not_an_acceptance_row(self):
        self.assertEqual(self.rules(add_b="T1-02 见下。\n"), [("R5", "T1-02")])

    def test_table_cell_and_crlf_and_bom(self):
        self.assertEqual(self.rules("\n| x | AA-9 |\n"), [("R2", "AA-9")])
        args = self.argv()
        for path, text in ((args[0], PLAN_A + "见 AA-9。\n"), (args[1], "\ufeff## 1. 梨\n\n| T1-01 | x |\n")):
            with open(path, "w", encoding="utf-8", newline="\r\n") as fh:
                fh.write(text)
        code, out, _ = self.main(args)
        self.assertEqual((code, out.count("[R2]")), (1, 1))


class Inputs(Base):
    def assert_refused(self, args):
        code, out, err = self.main(args)
        self.assertEqual((code, out), (2, ""), err)
        self.assertNotIn("Traceback", err)
        return err

    def test_empty_or_missing_input(self):
        for i in range(3):
            args = self.argv()
            self.write(os.path.basename(args[i]), " \n")
            self.assertIn("empty", self.assert_refused(args))
            args[i] = os.path.join(self.dir, "absent")
            self.assert_refused(args)

    def test_wrong_path_order(self):
        for order in ((1, 0, 2), (2, 1, 0), (0, 2, 1), (0, 0, 2)):
            args = self.argv()
            args[:3] = [args[i] for i in order]
            self.assert_refused(args)

    def test_config_that_would_check_nothing(self):
        for old, new in (('pointer = ["如前所述"]', "pointer = []"),
                         ('banned = ["大概", "好像"]', "banned = []"),
                         ('banned = ["大概", "好像"]', 'banned = "大概"'),
                         ('numbered = ["AA", "Q"]', "numbered = []"),
                         ('acceptance = ["T1"]', "acceptance = [1]"),
                         ("extra_patterns =", "extra_pattern ="),
                         ('base_column = ["旧", "出处"]', "base_column = []"),
                         ('[[retired]]\nname = "旧瓜名"\npattern = "OLDMELON-\\\\d+"', ""),
                         ('pattern = "OLDMELON-\\\\d+"', 'pattern = "x*"'),
                         ('pattern = "OLDMELON-\\\\d+"', 'pattern = "SECRET("'),
                         ('banned_skip = { ', 'banned_skip = { "大概" = ["大概"], '),
                         ("[labels]", "[labels"),
                         (CONFIG, "")):
            self.assertIn(old, CONFIG)
            args = self.argv()
            self.write("config.toml", CONFIG.replace(old, new))
            self.assertNotIn("SECRET", self.assert_refused(args), new)
        args = self.argv()
        os.remove(os.path.join(self.dir, "config.toml"))
        self.assert_refused(args)

    def test_unreadable_bytes(self):
        args = self.argv()
        with open(args[0], "wb") as fh:
            fh.write(b"\xff\xfe\x00")
        self.assert_refused(args)

    def test_malformed_exceptions_file_is_a_hit(self):
        for text in ("{", '{"exceptions": 5}', '{"exceptions": ["x"]}', "{}"):
            args = self.argv() + ["--exceptions", self.write("bad.json", text)]
            code, out, _ = self.main(args)
            self.assertEqual((code, "[R0]" in out), (1, True), text)


class Output(Base):
    def test_private_text_is_printed_only_on_request(self):
        args = self.argv("SECRETWORD 大概。\n")
        code, out, err = self.main(args)
        self.assertEqual(code, 1)
        self.assertIn(f"甲:{PLAN_A.count(chr(10)) + 1}: [R4]", out)
        for private in ("SECRETWORD", "大概"):
            self.assertNotIn(private, out + err)
        self.assertIn("SECRETWORD", self.main(args + ["--show-text"])[1])


if __name__ == "__main__":
    unittest.main()
