"""Tests for the pin manifest, its generator and its checks (plan2:A0A-14), on synthetic documents."""
from __future__ import annotations

import contextlib
import copy
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import check_plan2_manifest as checker
import gen_ledger
import gen_plan2_manifest as generator
import owner_approval as oa
import plan2_manifest_lib as lib
import validate_budget_authorization as budget
from test_owner_approval import FakeGitHub, git

REVIEWER = 4242
FIRST = """# first

| family | meaning |
|---|---|
| AM-01～AM-02 | a |
| D-01～D-04 | d |
| R01–R02 | r |
| N-01～N-02 | n |

| id | text |
|---|---|
| AM-01 | one |
| AM-02 | two |
| R01 | rule one |
| R02 | rule two, see A0A-01 |
| D-01 | decision in a row |
| **D-02** | decision in a bold row |

**D-03　heading decision**
- body line

| N-01 | non goal |
| N-02 | non goal |

**D-04　last decision**
- body

---

| AM-01 | a later table that is not the definition |
| D-03 | a later row that is not the definition |
""".encode()
SECOND = ("# second\n\n| id | text | check |\n|---|---|---|\n" + "".join(
    f"| {prefix}-01 | item | ok |\n" for prefix in lib.ACCEPTANCE_PREFIXES
)).encode()
BODIES = (FIRST, SECOND)
CLAUSES = 2 + 4 + 2 + 2 + len(lib.ACCEPTANCE_PREFIXES)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.work = Path(self.tmp.name)
        self.root = self.work / "repo"
        (self.root / "governance").mkdir(parents=True)
        git(self.root, "init", "-q")
        (self.work / "first.md").write_bytes(FIRST)
        (self.work / "second.md").write_bytes(SECOND)
        (self.work / "record.md").write_bytes(b"private record\n")

    def review_input(self, **change):
        value = {
            "plan2_version": "v3.3.6",
            "effective_date_utc": "2027-01-05",
            "level": "self",
            "reviewer": oa.OWNER_ID,
            "record": "record.md",
            "frozen_at_utc": "2027-01-01T00:00:00Z",
            "reviewed_at_utc": "2027-01-04T00:00:00Z",
        }
        value.update(change)
        path = self.work / "review.json"
        path.write_text(json.dumps(value), encoding="utf-8")
        return path

    def arguments(self):
        return ["--first", str(self.work / "first.md"), "--second", str(self.work / "second.md")]

    def run_tool(self, tool, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = tool.main([*args, "--repo-root", str(self.root)])
        return code, out.getvalue() + err.getvalue()

    def generate(self, **change):
        code, text = self.run_tool(generator, *self.arguments(), "--review", str(self.review_input(**change)))
        self.assertEqual(code, 0, text)
        return json.loads((self.root / lib.MANIFEST_PATH).read_text(encoding="utf-8"))

    def write(self, manifest):
        (self.root / lib.MANIFEST_PATH).write_text(lib.render(manifest), encoding="utf-8")

    def check(self, bodies=True):
        return self.run_tool(checker, *(self.arguments() if bodies else []))


class DefinitionTest(unittest.TestCase):
    def test_which_text_defines_each_id(self):
        found = lib.definitions(lib.text_of(FIRST), lib.text_of(SECOND))
        self.assertEqual(len(found), CLAUSES)
        self.assertEqual(found["AM-01"], (0, "| AM-01 | one |\n"))
        self.assertEqual(found["D-02"], (0, "| **D-02** | decision in a bold row |\n"))
        self.assertEqual(found["D-03"][1], "**D-03　heading decision**\n- body line\n\n| N-01 | non goal |\n| N-02 | non goal |\n")
        self.assertEqual(found["D-04"][1], "**D-04　last decision**\n- body\n")
        self.assertEqual(found["LC-01"][0], 1)

    def test_line_endings_do_not_change_a_clause_digest(self):
        names = lib.DEFAULT_FILE_NAMES
        crlf = tuple(raw.replace(b"\n", b"\r\n") for raw in BODIES)
        self.assertEqual(lib.pinned_clauses(BODIES, names), lib.pinned_clauses(crlf, names))

    def test_missing_extra_and_repeated_definitions_are_refused(self):
        first, second = lib.text_of(FIRST), lib.text_of(SECOND)
        for bad_first, bad_second in (
            (first.replace("| AM-02 | two |\n", ""), second),
            (first.replace("| N-02 | non goal |\n\n**D-04", "\n**D-04"), second),
            (first + "| R03 | beyond the stated range |\n", second),
            (first.replace("| D-01～D-04 | d |\n", ""), second),
            (first, second + "| G0-01 | again |\n"),
            (first, second + "| G0-03 | a hole before it |\n"),
            (first, second.replace("| A0A-01 | item | ok |\n", "")),
            (first + "see MT-02\n", second),
        ):
            with self.assertRaises(lib.ManifestError):
                lib.definitions(bad_first, bad_second)


class ManifestTest(Base):
    def test_generated_manifest_agrees_and_holds_no_text(self):
        manifest = self.generate()
        self.assertEqual(tuple(manifest), lib.TOP_KEYS)
        self.assertEqual(len(manifest["files"]), 2)
        self.assertEqual(len(manifest["clauses"]), CLAUSES)
        self.assertEqual(manifest["review"]["record_sha256"], lib.sha256(b"private record\n"))
        written = (self.root / lib.MANIFEST_PATH).read_text(encoding="utf-8")
        for word in ("decision", "non goal", "private record", "record.md", str(self.work)):
            self.assertNotIn(word, written)
        for bodies in (True, False):
            code, text = self.check(bodies)
            self.assertEqual(code, 0, text)

    def test_one_changed_byte_in_either_document_is_refused(self):
        self.generate()
        for name in ("first.md", "second.md"):
            original = (self.work / name).read_bytes()
            (self.work / name).write_bytes(original + b" ")
            self.assertEqual(self.check()[0], 1, name)
            (self.work / name).write_bytes(original)
        self.assertEqual(self.check()[0], 0)

    def test_a_removed_or_altered_clause_is_refused(self):
        manifest = self.generate()
        for index in (0, len(manifest["clauses"]) - 1):
            broken = copy.deepcopy(manifest)
            del broken["clauses"][index]
            self.write(broken)
            code, text = self.check()
            self.assertEqual(code, 1)
            self.assertIn("missing from clauses", text)
        broken = copy.deepcopy(manifest)
        broken["clauses"][0]["sha256"] = "0" * 64
        self.write(broken)
        self.assertEqual(self.check()[0], 1)

    def test_v47_digest_other_than_plan_sha_is_refused(self):
        manifest = self.generate()
        for place in (manifest, manifest["succession"]):
            broken = copy.deepcopy(manifest)
            target = broken if place is manifest else broken["succession"]
            target["v47_sha256"] = "0" * 64
            self.write(broken)
            self.assertEqual(self.check()[0], 1)
            self.assertEqual(self.check(bodies=False)[0], 1)

    def test_files_are_exactly_two(self):
        manifest = self.generate()
        manifest["files"].append(dict(manifest["files"][0], name="third.md", sha256="1" * 64))
        self.write(manifest)
        self.assertEqual(self.check(bodies=False)[0], 1)

    def test_the_optional_flagship_key(self):
        manifest = self.generate()
        self.assertNotIn(lib.OPTIONAL_KEY, manifest)
        for legal in ([], ["B-01"], sorted(lib.FLAGSHIP_LINES)):
            self.write(dict(manifest, **{lib.OPTIONAL_KEY: legal}))
            code, text = self.check()
            self.assertEqual(code, 0, text)
        for refused in (["B-02"], ["B-01", "B-01"], "B-01", {"B-01": 1}, None, [1], [["B-01"]]):
            self.write(dict(manifest, **{lib.OPTIONAL_KEY: refused}))
            self.assertEqual(self.check(bodies=False)[0], 1, refused)
        self.write(dict(manifest, **{lib.OPTIONAL_KEY: ["B-01"], "extra_object": {}}))
        self.assertEqual(self.check(bodies=False)[0], 1)

    def test_the_flagship_lines_are_the_budget_validators(self):
        self.assertEqual(lib.OPTIONAL_KEY, budget.FLAGSHIP_MANIFEST_KEY)
        self.assertEqual(lib.FLAGSHIP_LINES, budget.FLAGSHIP_LINES)

    def test_shape_errors_are_refused(self):
        manifest = self.generate()
        changes = [
            lambda m: m.pop("succession"),
            lambda m: m.update(signed_by="someone"),
            lambda m: m.update(extra_object={}),
            lambda m: m["review"].update(level="none"),
            lambda m: m["clauses"].append(dict(m["clauses"][0])),
            lambda m: m["clauses"][0].update(file="other.md"),
            lambda m: m["succession"].update(effective_date_utc="5 January"),
        ]
        for change in changes:
            broken = copy.deepcopy(manifest)
            change(broken)
            self.write(broken)
            self.assertEqual(self.check(bodies=False)[0], 1)
        (self.root / lib.MANIFEST_PATH).write_bytes(b'{"schema": 1, "schema": 2}')
        self.assertEqual(self.check(bodies=False)[0], 1)
        (self.root / lib.MANIFEST_PATH).unlink()
        self.assertEqual(self.check(bodies=False)[0], 1)

    def test_a_reference_to_an_id_outside_clauses_is_refused(self):
        self.generate()
        source = self.root / "note.md"
        source.write_text("see plan2:AM-02 and plan2:A0A-01; work item plan2:P0-9\n", encoding="utf-8")
        git(self.root, "add", "-A")
        self.assertEqual(self.check(bodies=False)[0], 0)
        source.write_text("see plan2:AM-09\n", encoding="utf-8")
        code, text = self.check(bodies=False)
        self.assertEqual(code, 1)
        self.assertIn("note.md: plan2:AM-09", text)

    def test_ids_and_the_version_use_ascii_digits(self):
        manifest = self.generate()
        lib.check_format(manifest)
        for change in (
            lambda m: m["clauses"][0].update(id="AM-\uff10\uff11"),
            lambda m: m.update(plan2_version="v\uff13.3.6"),
        ):
            broken = copy.deepcopy(manifest)
            change(broken)
            self.write(broken)
            self.assertEqual(self.check(bodies=False)[0], 1)

    def test_a_review_time_has_the_full_shape(self):
        manifest = self.generate()
        manifest["review"]["frozen_at_utc"] = "2026-12-30T05:09:37Z"
        lib.check_format(manifest)
        for refused in (
            "2026-12-30T5:9:37Z",
            "2026-1-30T05:09:37Z",
            "\uff12026-12-30T05:09:37Z",
            "2026-12-30T05:09:37Z\n",
        ):
            manifest["review"]["frozen_at_utc"] = refused
            with self.assertRaisesRegex(lib.ManifestError, "frozen_at_utc must be a UTC time"):
                lib.check_format(manifest)

    def test_the_effective_date_is_not_before_the_review_date(self):
        reviewed = {"reviewed_at_utc": "2027-01-04T23:59:59Z"}
        for level, reviewer in (("self", oa.OWNER_ID), ("independent", REVIEWER)):
            for date in ("2027-01-04", "2027-01-05"):
                self.generate(level=level, reviewer=reviewer, effective_date_utc=date, **reviewed)
            review = self.review_input(level=level, reviewer=reviewer, effective_date_utc="2027-01-03", **reviewed)
            code, text = self.run_tool(generator, *self.arguments(), "--review", str(review))
            self.assertEqual(code, 1, level)
            self.assertIn("before the review date", text)
        manifest = self.generate()
        manifest["succession"]["effective_date_utc"] = "2027-01-03"
        self.write(manifest)
        self.assertEqual(self.check(bodies=False)[0], 1)

    def test_a_waived_review_has_no_date_to_compare(self):
        self.generate(
            plan2_version="v3.3.7", level="waived", reviewer=None, reviewed_at_utc=None,
            effective_date_utc="2000-01-01",
        )
        self.assertEqual(self.check(bodies=False)[0], 0)

    def test_an_independent_review_is_not_before_the_freeze(self):
        independent = {"level": "independent", "reviewer": REVIEWER}
        self.generate(reviewed_at_utc="2027-01-01T00:00:00Z", **independent)
        review = self.review_input(reviewed_at_utc="2026-12-31T23:59:59Z", **independent)
        code, text = self.run_tool(generator, *self.arguments(), "--review", str(review))
        self.assertEqual(code, 1, text)
        self.assertIn("before the freeze", text)

    def test_work_item_numbers_and_placeholders_are_not_clause_references(self):
        self.generate()
        tails = (
            "P0-9", "P1-2", "P2-10", "RV-04", "RV-132", "UV-07", "ER-15", "AS-06", "K-19", "B-01",
            "A-1", "H-3", "<id>", "{item}", "$am", "[A-Z", "AM-01.a_label", "D-02(b)", "AM-01\u7684",
        )
        (self.root / "note.md").write_text(
            "".join(f"see plan2:{tail}\n" for tail in tails) + "a `plan2:` id and \"^plan2:\"\n",
            encoding="utf-8",
        )
        git(self.root, "add", "-A")
        code, text = self.check(bodies=False)
        self.assertEqual(code, 0, text)

    def test_a_reference_with_no_valid_shape_is_refused(self):
        self.generate()
        source = self.root / "note.md"
        source.write_text("", encoding="utf-8")
        git(self.root, "add", "-A")
        for tail in (
            "d-91", "D-9", "D91", "AM-1", "R1", "RV-4", "P0", "P0-", "XX-01", "AM-01x",
            "D-\uff19\uff11", "\uff24-91",
        ):
            source.write_text(f"see plan2:{tail} here\n", encoding="utf-8")
            code, text = self.check(bodies=False)
            self.assertEqual(code, 1, tail)
            self.assertIn("note.md: plan2:", text)

    def test_a_letter_or_digit_of_any_script_after_an_id_is_refused(self):
        self.generate()
        source = self.root / "note.md"
        source.write_text("", encoding="utf-8")
        git(self.root, "add", "-A")
        for tail in (
            "D-91\uff11", "D-91\u0661", "D-01\uff11", "D-01\u0661", "R01\u0661", "A0A-01\uff41",
            "P0-9\u0661", "RV-04\uff11", "A-1\uff21",
        ):
            source.write_text(f"see plan2:{tail} here\n", encoding="utf-8")
            code, text = self.check(bodies=False)
            self.assertEqual(code, 1, ascii(tail))
            self.assertIn("note.md: plan2:", text)

    def test_one_reference_does_not_swallow_the_next(self):
        self.generate()
        source = self.root / "note.md"
        source.write_text("", encoding="utf-8")
        git(self.root, "add", "-A")
        for line, named in (
            ("plan2:AM-01-plan2:D-999", "plan2:D-999"),
            ("plan2:P0-9-plan2:AM-99", "plan2:AM-99"),
        ):
            source.write_text(f"see {line} here\n", encoding="utf-8")
            code, text = self.check(bodies=False)
            self.assertEqual(code, 1, line)
            self.assertIn(f"note.md: {named}", text)

    def test_the_manifest_and_references_take_ascii_digits_only(self):
        manifest = self.generate()
        source = self.root / "note.md"
        source.write_text("", encoding="utf-8")
        git(self.root, "add", "-A")
        wide, arabic = "\uff11", "\u0661"

        def clause_id(value):
            return lambda m: m["clauses"][0].update(id=value)

        def version(value):
            return lambda m: m.update(plan2_version=value)

        def frozen(value):
            return lambda m: m["review"].update(frozen_at_utc=value)

        refused = (
            *(clause_id(value) for value in (
                f"AM-0{wide}", f"D-0{arabic}", f"N-0{wide}", f"R0{arabic}", f"A0A-0{wide}",
            )),
            version(f"v{wide}.3.6"),
            version(f"v3.{arabic}.6"),
            *(frozen(value) for value in (
                f"202{wide}-01-01T00:00:00Z", f"2027-0{wide}-01T00:00:00Z", f"2027-01-0{wide}T00:00:00Z", f"2026-12-1{wide}T00:00:00Z",
                f"2027-01-01T0{wide}:00:00Z", f"2027-01-01T00:0{wide}:00Z", f"2027-01-01T00:00:0{wide}Z",
            )),
        )
        for index, change in enumerate(refused):
            broken = copy.deepcopy(manifest)
            change(broken)
            self.write(broken)
            self.assertEqual(self.check(bodies=False)[0], 1, index)
        self.write(manifest)
        for tail in (
            f"P{wide}-9", f"P0-{wide}", f"RV-0{arabic}", f"B-{wide}1", f"A-{wide}", f"H-{arabic}",
            f"AM-0{wide}", f"D-{arabic}1", "P0-9x", "RV-04a", "B-01b", "A-12", "H-3x",
        ):
            source.write_text(f"see plan2:{tail} here\n", encoding="utf-8")
            code, text = self.check(bodies=False)
            self.assertEqual(code, 1, ascii(tail))
            self.assertIn("references that are no id", text)

    def test_a_document_with_a_non_ascii_digit_is_refused(self):
        manifest = self.generate()
        review = self.review_input()
        written = (self.root / lib.MANIFEST_PATH).read_bytes()
        for index, name, added in (
            (0, "first", "| AM-\uff19\uff19 | secretword |"),
            (0, "first", "| AM-01～AM-\uff19\uff19 | secretword |"),
            (0, "first", "**D-04\uff12 secretword**"),
            (0, "first", "secretword A0A-\uff19\uff19"),
            (1, "second", "| A0A-\u0669\u0669 | secretword | ok |"),
        ):
            bodies = list(BODIES)
            number = bodies[index].count(b"\n") + 1
            bodies[index] += f"{added}\n".encode()
            (self.work / f"{name}.md").write_bytes(bodies[index])
            refusal = f"the {name} document, line {number}, has a non-ASCII digit"
            code, text = self.run_tool(generator, *self.arguments(), "--review", str(review))
            self.assertEqual(code, 1, text)
            self.assertIn(refusal, text)
            self.assertNotIn("secretword", text)
            self.assertEqual((self.root / lib.MANIFEST_PATH).read_bytes(), written)
            self.write(dict(manifest, files=lib.pinned_files(tuple(bodies), lib.DEFAULT_FILE_NAMES)))
            code, text = self.check()
            self.assertEqual(code, 1, text)
            self.assertIn(refusal, text)
            self.assertNotIn("secretword", text)
            self.write(manifest)
            (self.work / f"{name}.md").write_bytes(BODIES[index])

    def test_a_waived_review_is_for_one_version_and_names_nobody(self):
        waived = {"plan2_version": "v3.3.7", "level": "waived", "reviewer": None, "reviewed_at_utc": None}
        manifest = self.generate(**waived)
        self.assertEqual(manifest["review"]["level"], "waived")
        self.assertIsNone(manifest["review"]["reviewer"])
        self.assertIsNone(manifest["review"]["reviewed_at_utc"])
        for bodies in (True, False):
            code, text = self.check(bodies)
            self.assertEqual(code, 0, text)
        self.assertIn("| `review_level` | `waived` |", gen_ledger.render_plan2(gen_ledger._load_plan2(self.root)))

    def test_a_waived_review_is_otherwise_refused(self):
        waived = {"plan2_version": "v3.3.7", "level": "waived", "reviewer": None, "reviewed_at_utc": None}
        for change, message in (
            ({"plan2_version": "v3.3.8"}, "valid for v3.3.7 only"),
            ({"reviewer": oa.OWNER_ID}, "no reviewer and no review time"),
            ({"reviewed_at_utc": "2027-01-04T00:00:00Z"}, "no reviewer and no review time"),
        ):
            code, text = self.run_tool(
                generator, *self.arguments(), "--review", str(self.review_input(**{**waived, **change}))
            )
            self.assertEqual(code, 1, change)
            self.assertIn(message, text)

    def test_the_other_levels_need_a_reviewer_and_a_review_time(self):
        for level in ("self", "independent"):
            for change, message in (
                ({"reviewer": None}, "review.reviewer must be"),
                ({"reviewed_at_utc": None}, "review.reviewed_at_utc must be"),
            ):
                review = {"plan2_version": "v3.3.7", "level": level, **change}
                if level == "independent" and "reviewer" not in change:
                    review["reviewer"] = REVIEWER
                code, text = self.run_tool(generator, *self.arguments(), "--review", str(self.review_input(**review)))
                self.assertEqual(code, 1, review)
                self.assertIn(message, text)

    def test_self_review_is_after_the_freeze_and_by_the_owner(self):
        for reviewed in ("2027-01-03T23:59:59Z", "2027-01-01T00:00:00Z"):
            self.generate(reviewed_at_utc=reviewed)
        (self.root / lib.MANIFEST_PATH).unlink()
        for change in (
            {"reviewed_at_utc": "2026-12-31T23:59:59Z"},
            {"reviewer": REVIEWER},
            {"level": "independent"},
        ):
            code, text = self.run_tool(generator, *self.arguments(), "--review", str(self.review_input(**change)))
            self.assertEqual(code, 1, text)
            self.assertFalse((self.root / lib.MANIFEST_PATH).exists())


class LedgerSectionTest(Base):
    def test_the_ledger_lists_the_pin_and_every_clause(self):
        self.assertIsNone(gen_ledger._load_plan2(self.root))
        manifest = self.generate()
        pin = gen_ledger._load_plan2(self.root)
        self.assertEqual(pin["clause_index"], manifest["clauses"])
        self.assertEqual(pin["manifest_sha256"], lib.sha256((self.root / lib.MANIFEST_PATH).read_bytes()))
        text = "\n".join(gen_ledger.render_plan2(pin))
        for clause in manifest["clauses"]:
            self.assertIn(f"| `{clause['id']}` |", text)

    def test_an_invalid_pin_stops_the_ledger(self):
        manifest = self.generate()
        manifest["files"].pop()
        self.write(manifest)
        with self.assertRaises(gen_ledger.LedgerError):
            gen_ledger._load_plan2(self.root)


class IndependentLevelTest(Base):
    def setUp(self):
        super().setUp()
        self.generate(level="independent", reviewer=REVIEWER)
        git(self.root, "add", "-A")
        git(self.root, "commit", "-q", "-m", "c")

    def test_without_a_commit_the_output_says_the_approvals_were_not_checked(self):
        github = FakeGitHub([])
        with patch.object(oa, "_run_gh", github):
            code, text = self.check()
        self.assertEqual(code, 0, text)
        self.assertIn("approvals=NOT_CHECKED", text)
        self.assertIn("批准未核对", text)
        self.assertEqual(github.requested, [])

    def test_with_a_commit_the_approvals_are_required(self):
        with patch.object(oa, "_run_gh", FakeGitHub([])):
            code, text = self.run_tool(checker, *self.arguments(), "--commit", "HEAD")
        self.assertEqual(code, 1, text)
        self.assertIn("approval_missing", text)
        self.assertNotIn("PLAN2_MANIFEST_OK", text)


class PublicCommentClausePrefixTest(unittest.TestCase):
    """Public code comments cite decision clauses with the `plan2:` prefix (plan2:A0A-09)."""

    BARE_DECISION_RE = __import__("re").compile(r"(?<!plan2:)(?<![A-Za-z0-9_])" r"D-[0-9]+\b")
    PUBLIC_ROOTS = ("crates/", "apps/", "scripts/", "frontend/")
    SCANNED_SUFFIXES = (".rs", ".py", ".js", ".mjs", ".css")

    @classmethod
    def _python_comment_spans(cls, text: str) -> list[tuple[int, str]]:
        import ast
        import tokenize

        spans: list[tuple[int, str]] = []
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT:
                spans.append((token.start[0], token.string))
        tree = ast.parse(text)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                doc = ast.get_docstring(node, clean=False)
                if doc is not None and node.body:
                    spans.append((node.body[0].lineno, doc))
        spans.sort(key=lambda item: item[0])
        return spans

    @classmethod
    def _c_style_comment_spans(cls, text: str, *, rust: bool, css: bool) -> list[tuple[int, str]]:
        spans: list[tuple[int, str]] = []
        i = 0
        n = len(text)
        line = 1
        while i < n:
            ch = text[i]
            if ch == "\n":
                line += 1
                i += 1
                continue
            if not css and ch == "/" and i + 1 < n and text[i + 1] == "/":
                end = text.find("\n", i)
                if end == -1:
                    end = n
                spans.append((line, text[i:end]))
                i = end
                continue
            if ch == "/" and i + 1 < n and text[i + 1] == "*":
                start_line = line
                start = i
                i += 2
                depth = 1
                while i < n and depth > 0:
                    if rust and text[i] == "/" and i + 1 < n and text[i + 1] == "*":
                        depth += 1
                        i += 2
                    elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                        depth -= 1
                        i += 2
                    else:
                        if text[i] == "\n":
                            line += 1
                        i += 1
                spans.append((start_line, text[start:i]))
                continue
            if rust and ch in ("r", "b"):
                # Rust raw string r#"..."# or br#"..."#
                j = i + 1
                if ch == "b" and j < n and text[j] == "r":
                    j += 1
                if ch == "r" or j > i + 1:
                    hashes = 0
                    while j < n and text[j] == "#":
                        hashes += 1
                        j += 1
                    if j < n and text[j] == '"':
                        i = j + 1
                        closing = '"' + ("#" * hashes)
                        end = text.find(closing, i)
                        if end == -1:
                            line += text[i:].count("\n")
                            break
                        line += text[i:end].count("\n")
                        i = end + len(closing)
                        continue
            if ch == '"' or (not rust and ch in ("'", "`")):
                quote = ch
                i += 1
                while i < n:
                    if text[i] == "\\" and i + 1 < n:
                        if text[i + 1] == "\n":
                            line += 1
                        i += 2
                    elif text[i] == quote:
                        i += 1
                        break
                    else:
                        if text[i] == "\n":
                            line += 1
                        i += 1
                continue
            if rust and ch == "'":
                # Skip Rust char literals like '"' or '\'' without misreading lifetimes like 'a.
                if i + 2 < n and text[i + 1] != "\\" and text[i + 2] == "'":
                    i += 3
                    continue
                if i + 3 < n and text[i + 1] == "\\" and text[i + 3] == "'":
                    i += 4
                    continue
            i += 1
        return spans

    @classmethod
    def find_bare_decision_comments(cls, rel_path: str, text: str) -> list[str]:
        if rel_path.endswith(".py"):
            spans = cls._python_comment_spans(text)
        elif rel_path.endswith(".rs"):
            spans = cls._c_style_comment_spans(text, rust=True, css=False)
        elif rel_path.endswith(".css"):
            spans = cls._c_style_comment_spans(text, rust=False, css=True)
        else:
            spans = cls._c_style_comment_spans(text, rust=False, css=False)
        hits: list[str] = []
        for lineno, content in spans:
            for offset, part in enumerate(content.splitlines()):
                for match in cls.BARE_DECISION_RE.finditer(part):
                    hits.append(f"{rel_path}:{lineno + offset}: {match.group(0)}")
        return hits

    def test_bare_decision_id_scanner_rejects_comments_and_ignores_literals(self):
        bare = "D" + "-62"
        other = "D" + "-101"
        py_src = (
            f'"""Module doc ({bare})."""\n'
            f'MSG = "{bare} volume lost"\n'
            f"# prefixed plan2:{bare} is fine\n"
            f"# bare {other} is refused\n"
        )
        self.assertEqual(
            self.find_bare_decision_comments("scripts/example.py", py_src),
            [f"scripts/example.py:1: {bare}", f"scripts/example.py:4: {other}"],
        )
        rs_src = (
            f"/// plan2:{bare}: prefixed ok\n"
            f"/// {bare}: bare refused\n"
            f'const LIT: &str = "{bare}";\n'
            f'const RAW: &str = r#"{bare} // {other}"#;\n'
            f"fn lifetime<'a>(_x: &'a str) {{ /* nested /* {other} */ */ let _q = '\"'; }}\n"
        )
        self.assertEqual(
            self.find_bare_decision_comments("crates/example.rs", rs_src),
            [f"crates/example.rs:2: {bare}", f"crates/example.rs:5: {other}"],
        )

    def test_tracked_public_comments_use_plan2_prefix_for_decision_ids(self):
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        listing = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z"],
            check=True,
            capture_output=True,
        ).stdout.decode("utf-8")
        hits: list[str] = []
        for rel_path in listing.split("\0"):
            if (
                not rel_path
                or not rel_path.startswith(self.PUBLIC_ROOTS)
                or not rel_path.endswith(self.SCANNED_SUFFIXES)
            ):
                continue
            path = repo_root / rel_path
            if path.is_symlink() or not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            hits.extend(self.find_bare_decision_comments(rel_path, text))
        self.assertEqual(hits, [], "bare decision IDs in public comments:\n" + "\n".join(hits))


if __name__ == "__main__":
    unittest.main()
