"""Checks on the vector copies under conformance-vectors/ (plan2:P0-9)."""
from __future__ import annotations

import hashlib
import json
import shlex
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NORMS = ROOT / "docs/phase2/norms"
VECTORS = "conformance-vectors"
PACKS = {
    "n10c-formal-socket": f"{VECTORS}/formal-socket",
    "n2-resolved-bundle": f"{VECTORS}/resolved-bundle",
    "n3-host-adapter": f"{VECTORS}/host-adapter",
}
# No interface pack registers these files, so their digests are pinned here.
MCP_CONFIG = f"{VECTORS}/mcp-config"
MCP_CONFIG_SHA256 = {
    "args.json": "796400844a2d4afb2bda460b5d3e33027c777b173242fd3d2e182bd923e526a5",
    "claude-code.mcp.json": "2dcc4f0f943aaacd6a006c11120ef053b8719453f210404a4f6a5b20c37d0a43",
    "claude-code.hooks.json": "68a010889c2e6c9138427c20b0a93855955be803b5bfc3d5418e83c719bec0d1",
    "claude-code.hooks.read-only.json": "3d658878012863136c16ab5f4d1a67aeb88279f3d694160f1490f2dfcb6c4172",
}


def _canonical(document):
    """Two-space indent, UTF-8 written as it is, one final line feed."""
    return (json.dumps(document, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def _command(values, *words):
    """One shell command line: fixed words, then each option with its quoted value."""
    line = ["rsia", *words]
    for flag, value in values:
        line += [f"--{flag}", shlex.quote(value)]
    return " ".join(line)


def _mcp_fragment(values):
    args = ["mcp-bridge", "--tool", "claude-code"]
    for flag, value in values.items():
        args += [f"--{flag}", value]
    return {"mcpServers": {"rsiagent": {"command": "rsia", "args": args, "alwaysLoad": True}}}


def _hooks_fragment(values):
    """Capture hooks exist only when a host token file is passed."""
    recall = _command(
        [(flag, values[flag]) for flag in ("endpoint", "token-file", "state-dir")],
        "recall", "--tool", "claude-code", "--part", "all",
    )

    def capture(phase):
        return _command(
            [(flag, values[flag]) for flag in ("endpoint", "host-token-file", "state-dir")],
            "capture", "--tool", "claude-code", "--phase", phase,
        )

    def entry(command, timeout, matcher=None):
        found = {} if matcher is None else {"matcher": matcher}
        found["hooks"] = [{"type": "command", "command": command, "timeout": timeout}]
        return found

    events = {
        "UserPromptSubmit": [entry(recall, 5)],
        "SessionStart": [entry(recall, 5, "compact")],
    }
    if "host-token-file" in values:
        events["SessionStart"].append(entry(capture("start"), 10, "startup|clear|fork"))
        events["PostToolUse"] = [entry(capture("event"), 5, "*")]
        events["PostToolUseFailure"] = [entry(capture("event"), 5, "*")]
        events["Stop"] = [entry(capture("flush"), 10)]
        events["SessionEnd"] = [entry(capture("end"), 10)]
    return {"hooks": events}


def _entries(pack):
    """The freeze.json items of a pack that name a target path."""
    freeze = json.loads((NORMS / pack / "freeze.json").read_text(encoding="utf-8"))
    return [item for item in freeze["items"] if item.get("target_path")]


class ConformanceVectorTests(unittest.TestCase):
    def test_every_registered_target_matches_its_source(self):
        for pack, directory in PACKS.items():
            entries = _entries(pack)
            # No entries means this test sees nothing.
            self.assertTrue(entries, pack)
            for entry in entries:
                with self.subTest(target=entry["target_path"]):
                    self.assertTrue(entry["target_path"].startswith(directory + "/"))
                    target = ROOT / entry["target_path"]
                    self.assertTrue(target.is_file())
                    data = target.read_bytes()
                    self.assertEqual(data, (NORMS / pack / entry["path"]).read_bytes())
                    self.assertEqual(hashlib.sha256(data).hexdigest(), entry["sha256"])

    def test_the_directories_hold_only_registered_files(self):
        targets = [entry["target_path"] for pack in PACKS for entry in _entries(pack)]
        self.assertTrue(targets)
        self.assertEqual(len(targets), len(set(targets)))
        for directory in PACKS.values():
            with self.subTest(directory=directory):
                found = {
                    path.relative_to(ROOT).as_posix()
                    for path in (ROOT / directory).rglob("*")
                    if not path.is_dir()
                }
                registered = {t for t in targets if t.startswith(directory + "/")}
                self.assertEqual(found - registered, set())


class McpConfigVectorTests(unittest.TestCase):
    def _bytes(self, name):
        return (ROOT / MCP_CONFIG / name).read_bytes()

    def test_the_directory_holds_exactly_the_pinned_files(self):
        found = {path.name for path in (ROOT / MCP_CONFIG).iterdir()}
        self.assertEqual(found, set(MCP_CONFIG_SHA256))
        for name, digest in MCP_CONFIG_SHA256.items():
            with self.subTest(name=name):
                self.assertEqual(hashlib.sha256(self._bytes(name)).hexdigest(), digest)

    def test_each_output_is_rebuilt_from_the_fixed_arguments(self):
        arguments = json.loads(self._bytes("args.json"))
        self.assertEqual(self._bytes("args.json"), _canonical(arguments))
        listed = [vector["file"] for vector in arguments["vectors"]]
        self.assertEqual(sorted(listed), sorted(set(MCP_CONFIG_SHA256) - {"args.json"}))
        build = {"mcp": _mcp_fragment, "hooks": _hooks_fragment}
        for vector in arguments["vectors"]:
            with self.subTest(name=vector["file"]):
                self.assertEqual(vector["tool"], "claude-code")
                values = {flag: arguments["values"][flag] for flag in vector["flags"]}
                self.assertEqual(self._bytes(vector["file"]), _canonical(build[vector["part"]](values)))

    def test_every_hook_command_splits_back_into_its_arguments(self):
        values = json.loads(self._bytes("args.json"))["values"]
        for name in ("claude-code.hooks.json", "claude-code.hooks.read-only.json"):
            events = json.loads(self._bytes(name))["hooks"]
            commands = [h["command"] for groups in events.values() for g in groups for h in g["hooks"]]
            self.assertTrue(commands, name)
            for command in commands:
                with self.subTest(name=name, command=command):
                    words = shlex.split(command)
                    self.assertEqual(words[0], "rsia")
                    given = dict(zip(words[2::2], words[3::2]))
                    for flag, value in values.items():
                        self.assertEqual(given.get(f"--{flag}", value), value)


if __name__ == "__main__":
    unittest.main()
