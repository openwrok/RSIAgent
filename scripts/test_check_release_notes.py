"""Tests for check_release_notes.py (plan2:A2-19)."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import check_release_notes as gate

REPO = Path(__file__).resolve().parent.parent
APPROVAL = "owner_approval: github_comment https://github.com/openwrok/RSIAgent/pull/1#issuecomment-2"


def notes():
    table = "".join(f"| {task} | {how} |\n" for task, how in gate.DISPOSITIONS.items())
    return "\n".join(
        [
            "# rsia-v2.0-memory",
            "effect: not_claimed",
            gate.NOT_CLAIMED_SENTENCE,
            "spec_review: waived",
            APPROVAL,
            "tag_signature: none",
            "来源登记：Hy-Memory",
            *gate.REQUIRED,
            "## 已知限制",
            *gate.LIMITS,
            "## 未覆盖范围",
            table,
        ]
    )


class ReleaseNotesTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.write(gate.APPROVALS, 'schema_version = "x"\n')
        self.write(gate.SOURCES, (REPO / gate.SOURCES).read_text(encoding="utf-8"))
        for used in ("crates/evo-storage/migrations", "crates/evo-storage/src/memory",
                     "crates/evo-engine/src/memory_extract"):
            (self.root / used).mkdir(parents=True)
        self.write("crates/evo-core/src/memory_policy.rs", "")
        self.write(gate.SCOPE, json.dumps({"e_scopes": dict.fromkeys(gate.DISPOSITIONS, {})}))

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run_gate(self, text, draft=False):
        with contextlib.redirect_stdout(io.StringIO()):
            return gate.check(self.root, self.write("notes.md", text), draft)

    def passes(self, text, draft=False):
        self.assertEqual(self.run_gate(text, draft)[0], [])

    def refused(self, text, needle, draft=False):
        errors = self.run_gate(text, draft)[0]
        self.assertTrue(any(needle in error for error in errors), f"{needle!r} not in {errors}")

    def record(self, stem, write_verified=True):
        body = dict.fromkeys(gate.RECORD_KEYS, "x")
        body.update(tool=stem, write_verified=write_verified)
        return self.write(f"{gate.HOST_RECORDS}/{stem}.json", json.dumps(body))

    def test_complete_notes_pass(self):
        self.passes(notes())

    def test_effect_line_and_sentence(self):
        self.refused(notes().replace(gate.NOT_CLAIMED_SENTENCE, ""), "fixed sentence")
        self.refused(notes() + "\neffect: not_claimed", "exactly one `effect:`")
        self.refused(notes().replace("effect: not_claimed", "effect: pass"), "exactly not_claimed")

    def test_not_claimed_refuses_effect_words_and_an_allow_list(self):
        self.refused(notes() + "\n召回率提升了", "forbids")
        self.refused(notes() + "\n12 %", "forbids")
        self.write(gate.APPROVALS, '[[policy]]\nreport_sha256 = "' + "a" * 64 + '"\n')
        self.refused(notes(), "empty")

    def test_descriptive_needs_one_entry_and_its_digest(self):
        text = notes().replace("effect: not_claimed", "effect: descriptive")
        self.refused(text, "exactly one entry")
        self.write(gate.APPROVALS, '[[policy]]\nreport_sha256 = "' + "a" * 64 + '"\n')
        self.refused(text, "report SHA-256")
        self.passes(text + "\n" + "a" * 64)

    def test_missing_allow_list_fails_closed(self):
        (self.root / gate.APPROVALS).unlink()
        self.refused(notes(), "cannot check")

    def test_banned_wording_and_signature_claims(self):
        for phrase in ("任何 MCP 工具", "多宿主通用", "越用越聪明", "越改越好"):
            self.refused(notes() + "\n" + phrase, "banned wording")
        self.refused(notes() + "\n标签已签名", "signed")
        self.refused(notes().replace("tag_signature: none", "tag_signature: gpg"), "must be none")

    def test_required_text_and_sections(self):
        for item in (*gate.REQUIRED, *gate.LIMITS):
            self.refused(notes().replace(item, ""), item)
        self.refused(notes().replace("## 已知限制", "## 限制"), "已知限制")

    def test_uncovered_table_must_match(self):
        self.refused(notes().replace("| E10 | 延至三期 |", "| E10 | 二期承接 |"), "E10 must be")
        self.refused(notes().replace("| E10 | 延至三期 |\n", ""), "E10 must be")
        self.refused(notes() + "| E99 | 延至三期 |\n", "unknown task")
        self.refused(notes() + "| E10 | 延至三期 |\n", "twice")

    def test_named_tool_needs_a_record(self):
        text = notes() + "\n支持 Codex。"
        self.refused(text, "Codex is named without a record")
        path = self.record("codex")
        self.passes(text)
        body = path.read_text(encoding="utf-8")
        path.write_text(body.replace("{", '{"tool": "codex", ', 1), encoding="utf-8")
        self.refused(text, "duplicate key")

    def test_every_tool_in_a_joined_list_is_found(self):
        errors = self.run_gate(notes() + "\n支持 Claude Code/Codex/OpenCode")[0]
        for name in ("Claude Code", "Codex", "OpenCode"):
            self.assertTrue(any(e.startswith(name + " is named") for e in errors), name)

    def test_disguised_tool_names_are_found(self):
        for spelled, name in (
            ("codex", "Codex"), ("CODEX", "Codex"), ("claude code", "Claude Code"),
            ("ClaudeCode", "Claude Code"), ("Claude  Code", "Claude Code"),
            ("**Claude** Code", "Claude Code"), ("[Claude](https://x.test) Code", "Claude Code"),
            ("Co\u200bdex", "Codex"), ("Ｃｏｄｅｘ", "Codex"), ("gemini-cli", "Gemini CLI"),
        ):
            with self.subTest(spelled):
                self.refused(notes() + f"\n支持 {spelled}。", f"{name} is named")
        self.passes(notes() + "\n见 reports/host-support/codex.json 与 API")

    def test_disguised_wording_is_found(self):
        for text, needle in (
            ("越用**越**聪明", "banned wording"), ("任何 `MCP` 工具", "banned wording"),
            ("多宿\u200b主通用", "banned wording"), ("已 签名", "signed"),
            ("已**签**名", "signed"), ("提\u200b升", "forbids"),
        ):
            with self.subTest(text):
                self.refused(notes() + "\n" + text, needle)

    def test_write_verification(self):
        self.record("codex", write_verified=False)
        self.refused(notes() + "\nCodex", "required tool")
        self.record("cursor", write_verified=False)
        self.refused(notes() + "\nCursor", "只能取回")
        (self.root / gate.HOST_RECORDS / "codex.json").unlink()
        self.passes(notes() + "\nCursor：只能取回，不能写入")

    def test_source_registry(self):
        self.refused(notes().replace("Hy-Memory", ""), "do not name")
        (self.root / "crates/evo-core/src/memory_policy.rs").unlink()
        self.refused(notes(), "used_in")

    def test_placeholders_pass_only_as_draft(self):
        text = notes().replace(APPROVAL, "owner_approval: 待实测") + "\nCodex：待实测"
        errors, pending = self.run_gate(text, draft=True)
        self.assertEqual(errors, [])
        self.assertEqual(len(pending), 3)
        self.refused(text, "Codex is named")
        self.refused(text, "github_comment")
        self.refused(text, "placeholder")
        self.refused(notes() + "\nCodex 可用", "Codex is named", draft=True)

    def test_repository_registry_is_well_formed(self):
        errors = []
        gate.check_sources(REPO, "Hy-Memory", errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
