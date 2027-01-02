"""Checks on the vector copies under conformance-vectors/ (plan2:P0-9)."""
from __future__ import annotations

import hashlib
import json
import re
import shlex
import tomllib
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
FROZEN_CLAUDE_MCP_CONFIG_FILES = frozenset({
    "args.json",
    "claude-code.mcp.json",
    "claude-code.hooks.json",
    "claude-code.hooks.read-only.json",
})
MCP_CONFIG_SHA256 = {
    "args.json": "796400844a2d4afb2bda460b5d3e33027c777b173242fd3d2e182bd923e526a5",
    "claude-code.mcp.json": "2dcc4f0f943aaacd6a006c11120ef053b8719453f210404a4f6a5b20c37d0a43",
    "claude-code.hooks.json": "68a010889c2e6c9138427c20b0a93855955be803b5bfc3d5418e83c719bec0d1",
    "claude-code.hooks.read-only.json": "3d658878012863136c16ab5f4d1a67aeb88279f3d694160f1490f2dfcb6c4172",
    "codex.mcp.toml": "acdb35d11b743067c1ba0384059be83714464c6bf79c4dfa18ea09ac2ea3cfa4",
    "gemini-cli.mcp.json": "40da311aef5d379c36459af75b654e807b49bc500207f6acfe06fb53a4f298fa",
    "antigravity.mcp.json": "b1d0ea5eff7864004ed33615229664d76ff8db90b8c77e0fba98ffa751720665",
    "cursor.mcp.json": "55ec0399fb6d97a10cf4b2b33369382ef6131319bc3111c135413036aaf4edd0",
    "opencode.mcp.json": "8a00393fbf60bcf534f99750921579ec86b9a444628da1e63be5ff26a2bc66df",
    "opencode.v2.mcp.json": "debe17b7c519b66c184485ec53595235103349bdfac11250910b85b1b6f6b5b5",
    "pi.mcp.json": "e1bc311f127d0cdbae988e2d0703bb390c6bd91c510589e8740000742981fad7",
}
COMPILER_DERIVATION = f"{VECTORS}/compiler-derivation"
COMPILER_DERIVATION_SHA256 = {
    "formal-empty-root.json": "827f514c21d3d93eba544dc31a5c6424fd1f2a081209753e2810f766f2840992",
}
AUTHENTICATED_BUNDLE_V4 = f"{VECTORS}/authenticated-bundle-v4"
AUTHENTICATED_BUNDLE_V4_SHA256 = {
    "empty-root-zero-skill-v4.json": "a38912860b2130d1aa01b20491910c436ede96fbfefe9538e9b8ad14d3c5b5ee",
    "v3-parent-v4-child-candidate.json": "050fb36eb777f9823550ec7ed3ee319e892daf7ed13e19cd84854744f1583528",
    "v4-parent-v4-child-candidate.json": "b47ef56cf0f8e7f40ec2de61f8f076faf2869e4ee3d3acff41a5450b31c22946",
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


def _bridge_args(tool, values):
    args = ["mcp-bridge", "--tool", tool]
    for flag in ("endpoint", "token-file"):
        args += [f"--{flag}", values[flag]]
    return args


def _mcp_fragment(values):
    return {"mcpServers": {"rsiagent": {"command": "rsia", "args": _bridge_args("claude-code", values), "alwaysLoad": True}}}


def _standard_mcp_fragment(tool, values):
    return {"mcpServers": {"rsiagent": {"command": "rsia", "args": _bridge_args(tool, values)}}}


def _opencode_mcp_fragment(values, generation):
    entry = {"rsiagent": {"type": "local", "command": ["rsia", *_bridge_args("opencode", values)]}}
    if generation == "v1":
        return {"mcp": entry}
    return {"mcp": {"servers": entry}}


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
        self.assertEqual(sorted(listed), sorted(FROZEN_CLAUDE_MCP_CONFIG_FILES - {"args.json"}))
        build = {"mcp": _mcp_fragment, "hooks": _hooks_fragment}
        for vector in arguments["vectors"]:
            with self.subTest(name=vector["file"]):
                self.assertEqual(vector["tool"], "claude-code")
                values = {flag: arguments["values"][flag] for flag in vector["flags"]}
                self.assertEqual(self._bytes(vector["file"]), _canonical(build[vector["part"]](values)))

    def test_six_tool_mcp_vectors_match_canonical_json_and_parsed_toml(self):
        values = json.loads(self._bytes("args.json"))["values"]
        json_vectors = {
            "gemini-cli.mcp.json": _standard_mcp_fragment("gemini-cli", values),
            "antigravity.mcp.json": _standard_mcp_fragment("antigravity", values),
            "cursor.mcp.json": _standard_mcp_fragment("cursor", values),
            "pi.mcp.json": _standard_mcp_fragment("pi", values),
            "opencode.mcp.json": _opencode_mcp_fragment(values, "v1"),
            "opencode.v2.mcp.json": _opencode_mcp_fragment(values, "v2"),
        }
        for fname, expected_doc in json_vectors.items():
            with self.subTest(name=fname):
                raw = self._bytes(fname)
                self.assertEqual(raw, _canonical(expected_doc))
                self.assertEqual(json.loads(raw.decode("utf-8")), expected_doc)

        codex_raw = self._bytes("codex.mcp.toml").decode("utf-8")
        parsed_codex = tomllib.loads(codex_raw)
        self.assertEqual(
            parsed_codex,
            {
                "mcp_servers": {
                    "rsiagent": {
                        "command": "rsia",
                        "args": _bridge_args("codex", values),
                    }
                }
            },
        )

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


class CompilerDerivationVectorTests(unittest.TestCase):
    """Independent pure-Python recalculation for conformance-vectors/compiler-derivation/ (plan2:H2-11)."""

    def _bytes(self, name):
        return (ROOT / COMPILER_DERIVATION / name).read_bytes()

    @staticmethod
    def _compact(obj):
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _jcs(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _sha256(data):
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _ordered(mapping, keys):
        if set(mapping.keys()) != set(keys):
            raise AssertionError(f"key mismatch: {sorted(mapping.keys())} != {sorted(keys)}")
        return {key: mapping[key] for key in keys}

    @classmethod
    def _ord_skill(cls, skill):
        return cls._ordered(
            skill,
            ["content", "applicability", "counterexample", "required_capabilities", "dependencies"],
        )

    @classmethod
    def _ord_strategy(cls, strategy):
        return cls._ordered(
            strategy,
            ["schema_version", "instruction", "max_candidates", "max_rounds", "require_counterexample"],
        )

    @staticmethod
    def _ord_capabilities(caps):
        return {
            "available": sorted(set(caps["available"])),
            "granted": sorted(set(caps["granted"])),
        }

    @classmethod
    def _ord_system_snapshot(cls, snapshot):
        return cls._ordered(
            snapshot,
            [
                "schema_version",
                "profile_id",
                "host_id",
                "host_version",
                "model_id",
                "tools",
                "mandatory_context_digest",
            ],
        )

    @classmethod
    def _ord_profile_registration(cls, profile):
        ordered = cls._ordered(
            profile,
            [
                "id",
                "schema_version",
                "namespace",
                "profile_id",
                "version",
                "host_registration_id",
                "provider_registration_id",
                "resource_instrumentation_id",
                "system_snapshot",
                "capabilities",
                "environment_digest",
                "baseline_skill",
                "baseline_strategy",
                "dependencies",
                "purpose",
                "application_order",
                "authorized_by",
            ],
        )
        ordered["system_snapshot"] = cls._ord_system_snapshot(ordered["system_snapshot"])
        ordered["capabilities"] = cls._ord_capabilities(ordered["capabilities"])
        ordered["baseline_skill"] = cls._ord_skill(ordered["baseline_skill"])
        ordered["baseline_strategy"] = cls._ord_strategy(ordered["baseline_strategy"])
        return ordered

    @classmethod
    def _ord_empty_root(cls, root):
        ordered = cls._ordered(
            root,
            [
                "id",
                "schema_version",
                "namespace",
                "profile_registration_id",
                "profile_digest",
                "host_registration_id",
                "skill",
                "strategy",
                "authorized_by",
            ],
        )
        ordered["skill"] = cls._ord_skill(ordered["skill"])
        ordered["strategy"] = cls._ord_strategy(ordered["strategy"])
        return ordered

    def test_the_directory_holds_exactly_the_pinned_files(self):
        found = {path.name for path in (ROOT / COMPILER_DERIVATION).iterdir()}
        self.assertEqual(found, set(COMPILER_DERIVATION_SHA256))
        for name, digest in COMPILER_DERIVATION_SHA256.items():
            with self.subTest(name=name):
                self.assertEqual(self._sha256(self._bytes(name)), digest)

    def test_formal_empty_root_is_rebuilt_independently_from_raw_records(self):
        raw = self._bytes("formal-empty-root.json")
        vector = json.loads(raw)
        self.assertEqual(raw, _canonical(vector))
        self.assertEqual(vector["case"], "formal_empty_root")
        self.assertEqual(vector["anchor"], "plan2:H2-11")

        ctx = vector["context"]
        inputs = vector["inputs"]
        expected = vector["expected"]

        profile_reg = self._ord_profile_registration(inputs["profile_registration"])
        empty_root = self._ord_empty_root(inputs["empty_root"])
        profile_digest = self._sha256(self._compact(profile_reg))
        baseline_digest = profile_digest
        parent_digest = self._sha256(self._compact(empty_root))

        self.assertEqual(inputs["profile_selection"]["registration_digest"], profile_digest)
        self.assertEqual(empty_root["profile_digest"], profile_digest)
        zero_bundle = inputs["zero_skill_bundle"]
        self.assertEqual(zero_bundle["bundle"]["parent_digest"], parent_digest)
        self.assertEqual(zero_bundle["bundle"]["baseline_digest"], baseline_digest)
        self.assertEqual(zero_bundle["id"], f"formal-bundle-{zero_bundle['bundle']['digest']}")
        self.assertEqual(zero_bundle["input"]["revoke_watermark"], inputs["watermark"]["seq"])

        compiler = {
            "profile": {
                "id": profile_reg["profile_id"],
                "evolution_enabled": True,
                "parent_digest": parent_digest,
                "baseline_digest": baseline_digest,
            },
            "search_parent": empty_root["skill"],
            "baseline": profile_reg["baseline_skill"],
            "search_parent_strategy": empty_root["strategy"],
            "expected_parent_strategy_digest": None,
            "baseline_strategy": profile_reg["baseline_strategy"],
            "capabilities": profile_reg["capabilities"],
            "environment_digest": profile_reg["environment_digest"],
            "purpose": "development",
            "revoke_watermark": inputs["watermark"]["seq"],
        }
        derived = {
            "parent": {"kind": "empty_root", "id": empty_root["id"]},
            "compiler": compiler,
        }

        request = inputs["request"]
        stable_preimage = (
            f"{ctx['namespace']}\0{ctx['admin_actor']}\0{ctx['operation']}\0{request['request_key']}"
        ).encode("utf-8")
        stable_hex = self._sha256(stable_preimage)[:24]
        job_id = f"management-job-{stable_hex}"
        private_input_id = f"management-input-{stable_hex}"
        step_control_id = "devstepctl-" + self._sha256(
            self._jcs(
                {
                    "schema": "rsia.development_step_control_id.v1",
                    "namespace": ctx["namespace"],
                    "base_control_id": ctx["base_control_id"],
                    "owner_kind": "job",
                    "owner_id": job_id,
                }
            )
        )[:32]

        payload_struct = {
            "operation": "optimization_step",
            "schema_version": request["schema_version"],
            "request_key": request["request_key"],
            "profile_id": request["profile_id"],
            "source_selection_ref": request["source_selection_ref"],
            "edit_template_ref": request["edit_template_ref"],
            "improver_patch_ref": request["improver_patch_ref"],
            "development_control_id": request["development_control_id"],
        }
        payload_digest = self._sha256(self._compact(payload_struct))

        private_input_v2 = {
            "id": private_input_id,
            "schema_version": "rsia.management_private_input.v2",
            "operation": ctx["operation"],
            "payload_digest": payload_digest,
            "payload": payload_struct,
            "step_control_id": step_control_id,
            "derived": derived,
        }

        # Verify frozen management-private-input.v2 structural invariants.
        self.assertEqual(
            set(private_input_v2.keys()),
            {
                "id",
                "schema_version",
                "operation",
                "payload_digest",
                "payload",
                "step_control_id",
                "derived",
            },
        )
        self.assertRegex(private_input_v2["id"], r"^management-input-[0-9a-f]{24}\Z")
        self.assertRegex(private_input_v2["step_control_id"], r"^devstepctl-[0-9a-f]{32}\Z")
        self.assertIsNone(private_input_v2["derived"]["compiler"]["expected_parent_strategy_digest"])
        self.assertEqual(private_input_v2["payload"]["operation"], "optimization_step")

        expected_digests = {
            "profile_digest": profile_digest,
            "baseline_digest": baseline_digest,
            "parent_digest": parent_digest,
            "job_id": job_id,
            "private_input_id": private_input_id,
            "step_control_id": step_control_id,
            "payload_digest": payload_digest,
            "compiler_digest": self._sha256(self._compact(compiler)),
            "compiler_canonical_digest": self._sha256(self._jcs(compiler)),
            "derived_digest": self._sha256(self._compact(derived)),
            "derived_canonical_digest": self._sha256(self._jcs(derived)),
            "private_input_v2_canonical_digest": self._sha256(self._jcs(private_input_v2)),
        }
        self.assertEqual(expected["digests"], expected_digests)
        self.assertEqual(expected["compiler"], compiler)
        self.assertEqual(expected["derived"], derived)
        self.assertEqual(expected["private_input_v2"], private_input_v2)


class AuthenticatedBundleV4VectorTests(unittest.TestCase):
    """Independent pure-Python verification for conformance-vectors/authenticated-bundle-v4/ (plan2:A1-18)."""

    def _bytes(self, name):
        return (ROOT / AUTHENTICATED_BUNDLE_V4 / name).read_bytes()

    @staticmethod
    def _compact(obj):
        return json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _jcs(obj):
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @staticmethod
    def _sha256(data):
        return hashlib.sha256(data).hexdigest()

    @staticmethod
    def _unsigned_bundle_digest(bundle):
        unsigned = dict(bundle)
        unsigned["digest"] = ""
        return hashlib.sha256(
            json.dumps(unsigned, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        ).hexdigest()

    def test_the_directory_holds_exactly_the_pinned_files(self):
        found = {path.name for path in (ROOT / AUTHENTICATED_BUNDLE_V4).iterdir()}
        self.assertEqual(found, set(AUTHENTICATED_BUNDLE_V4_SHA256))
        for name, digest in AUTHENTICATED_BUNDLE_V4_SHA256.items():
            with self.subTest(name=name):
                self.assertEqual(self._sha256(self._bytes(name)), digest)

    def test_every_v4_credential_vector_recomputes_independently(self):
        for name in sorted(AUTHENTICATED_BUNDLE_V4_SHA256):
            with self.subTest(name=name):
                raw = self._bytes(name)
                vector = json.loads(raw)
                self.assertEqual(raw, _canonical(vector))
                self.assertEqual(vector["anchor"], "plan2:A1-18")

                cred = vector["credential"]
                expected = vector["expected"]
                self.assertEqual(
                    list(cred.keys()),
                    [
                        "id",
                        "schema_version",
                        "bundle",
                        "input",
                        "binding",
                        "original_baseline",
                        "original_parent",
                    ],
                )
                self.assertEqual(cred["schema_version"], "rsia.authenticated_bundle.v4")

                baseline = cred["original_baseline"]
                self.assertEqual(baseline["schema_version"], "rsia.frozen_compiler_profile.v2")
                baseline_digest = self._sha256(self._compact(baseline))
                self.assertEqual(baseline_digest, expected["baseline_digest"])

                parent = cred["original_parent"]
                if parent["authority"] == "empty_root":
                    root = parent["root"]
                    self.assertEqual(root["schema_version"], "rsia.empty_root_authorization.v1")
                    self.assertEqual(root["profile_digest"], baseline_digest)
                    parent_digest = self._sha256(self._compact(root))
                else:
                    self.assertEqual(parent["authority"], "approved_release")
                    parent_bundle = parent["bundle"]
                    self.assertIn(
                        parent_bundle["schema_version"],
                        ("rsia.resolved_bundle.v3", "rsia.resolved_bundle.v4"),
                    )
                    expected_parent_origins = (
                        8 if parent_bundle["schema_version"] == "rsia.resolved_bundle.v3" else 9
                    )
                    self.assertEqual(len(parent_bundle["origins"]), expected_parent_origins)
                    recomputed_parent = self._unsigned_bundle_digest(parent_bundle)
                    self.assertEqual(recomputed_parent, parent_bundle["digest"])
                    parent_digest = parent_bundle["digest"]
                self.assertEqual(parent_digest, expected["parent_digest"])

                bundle = cred["bundle"]
                self.assertEqual(
                    list(bundle.keys()),
                    [
                        "schema_version",
                        "compiler_version",
                        "profile_id",
                        "parent_digest",
                        "baseline_digest",
                        "skill",
                        "improver",
                        "memory_policy",
                        "origins",
                        "digest",
                    ],
                )
                self.assertEqual(bundle["schema_version"], "rsia.resolved_bundle.v4")
                self.assertEqual(bundle["compiler_version"], "rsia.bundle_compiler.v4")
                self.assertEqual(bundle["baseline_digest"], baseline_digest)
                self.assertEqual(bundle["parent_digest"], parent_digest)
                self.assertEqual(len(bundle["origins"]), 9)
                self.assertEqual(bundle["origins"][-1]["field"], "memory_policy")
                if bundle["memory_policy"] is None:
                    policy_digest = None
                    ninth_value_digest = self._sha256(b"null")
                else:
                    policy_digest = self._sha256(self._jcs(bundle["memory_policy"]))
                    ninth_value_digest = policy_digest
                self.assertEqual(policy_digest, expected["memory_policy_digest"])
                self.assertEqual(bundle["origins"][-1]["value_digest"], ninth_value_digest)

                bundle_digest = self._unsigned_bundle_digest(bundle)
                self.assertEqual(bundle_digest, bundle["digest"])
                self.assertEqual(bundle_digest, expected["bundle_digest"])

                candidate_id = vector["candidate_id"]
                if candidate_id is None:
                    expected_id = f"formal-bundle-{bundle_digest}"
                else:
                    suffix = self._sha256(candidate_id.encode("utf-8"))[:32]
                    expected_id = f"formal-bundle-{bundle_digest}-{suffix}"
                self.assertEqual(cred["id"], expected_id)
                self.assertEqual(cred["id"], expected["credential_id"])
                self.assertLessEqual(len(cred["id"]), 111)
                self.assertRegex(
                    cred["id"],
                    r"^formal-bundle-[0-9a-f]{64}(-[0-9a-f]{32})?\Z",
                )

                binding = cred["binding"]
                self.assertEqual(binding["schema_version"], "rsia.formal_compiler_input_binding.v3")
                closure = binding["closure"]
                closure_digest = self._sha256(self._compact([closure["nodes"], closure["edges"]]))
                self.assertEqual(closure_digest, closure["digest"])
                self.assertEqual(closure_digest, expected["closure_digest"])

                unsigned_binding = dict(binding)
                unsigned_binding["binding_digest"] = ""
                binding_digest = self._sha256(self._compact(unsigned_binding))
                self.assertEqual(binding_digest, binding["binding_digest"])
                self.assertEqual(binding_digest, expected["binding_digest"])

                comp_input = cred["input"]
                self.assertEqual(comp_input["profile"]["id"], bundle["profile_id"])
                self.assertEqual(comp_input["profile"]["baseline_digest"], baseline_digest)
                self.assertEqual(comp_input["profile"]["parent_digest"], parent_digest)
                self.assertEqual(comp_input["environment_digest"], baseline["environment_digest"])
                self.assertEqual(comp_input["revoke_watermark"], binding["watermark"][0])
                self.assertEqual(comp_input["search_parent"], bundle["skill"])
                self.assertEqual(comp_input["search_parent_strategy"], bundle["improver"])


if __name__ == "__main__":
    unittest.main()
