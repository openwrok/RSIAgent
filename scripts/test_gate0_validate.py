#!/usr/bin/env python3
"""Unit and CLI tests for eval/gate0/rsia-gate0-validate.py (rsia.gate0_registration.v1)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

REPO_ROOT = SCRIPT_DIR.parent
VALIDATOR_PATH = REPO_ROOT / "eval" / "gate0" / "rsia-gate0-validate.py"
SCHEMA_PATH = (
    REPO_ROOT / "eval" / "gate0" / "schema" / "rsia.gate0_registration.v1.json"
)
TEMPLATE_PATH = (
    REPO_ROOT / "eval" / "gate0" / "schema" / "template.registration.json"
)
DELTA_PATH = (
    REPO_ROOT
    / "docs/phase2/norms/n9-evidence-interfaces/gate0-registration.delta.json"
)


def _load_validator():
    spec = importlib.util.spec_from_file_location(
        "rsia_gate0_validate", VALIDATOR_PATH
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gv = _load_validator()

TEMPLATE_GRADER_PY = (
    '#!/usr/bin/env python3\n'
    '"""Deterministic Gate 0 template grader fixture."""\n'
    "\n\n"
    "def grade() -> int:\n"
    "    return 0\n"
)


def _git_env(*, timestamp: str = "1736899200 +0000") -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_CONFIG_NOSYSTEM="1",
        GIT_CONFIG_GLOBAL=os.devnull,
        GIT_CONFIG_SYSTEM=os.devnull,
        GIT_AUTHOR_NAME="Gate0 Fixture",
        GIT_AUTHOR_EMAIL="fixture@example.org",
        GIT_COMMITTER_NAME="Gate0 Fixture",
        GIT_COMMITTER_EMAIL="fixture@example.org",
        GIT_AUTHOR_DATE=timestamp,
        GIT_COMMITTER_DATE=timestamp,
    )
    return env


def _git(repo: Path, args: list[str], *, timestamp: str = "1736899200 +0000") -> str:
    res = subprocess.run(
        [
            "git",
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            *args,
        ],
        cwd=str(repo),
        env=_git_env(timestamp=timestamp),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args)} failed ({res.returncode}): "
            f"{res.stderr.decode('utf-8', errors='replace')}"
        )
    return res.stdout.decode("utf-8", errors="replace").strip()


def _make_cluster(
    cluster_id: str,
    repo_url: str,
    base_commit: str,
    *,
    dedup_group: str | None = None,
    template_name: str = "template-v1",
) -> dict[str, Any]:
    return {
        "cluster_id": cluster_id,
        "repo_url": repo_url,
        "base_commit": base_commit,
        "parent_template": template_name,
        "source": "public_repo_fixture",
        "exposure_status": "public_pretraining_unverified",
        "content_sha256": hashlib.sha256(
            f"{cluster_id}:content".encode("utf-8")
        ).hexdigest(),
        "dedup_group": dedup_group or f"dg-{cluster_id}",
        "subtasks": [
            f"{cluster_id}-s1",
            f"{cluster_id}-s2",
            f"{cluster_id}-s3",
        ],
    }


def _build_template_pools() -> tuple[dict[str, Any], dict[str, Any]]:
    dev_repos = [
        ("https://example.org/dev-r1.git", "1" * 40),
        ("https://example.org/dev-r2.git", "2" * 40),
    ]
    holdout_repos = [
        ("https://example.org/holdout-r1.git", "3" * 40),
        ("https://example.org/holdout-r2.git", "4" * 40),
        ("https://example.org/holdout-r3.git", "5" * 40),
        ("https://example.org/holdout-r4.git", "6" * 40),
    ]
    dev_clusters = [
        _make_cluster(
            f"dev-r{ri}-c{ci:02d}",
            repo_url,
            base_commit,
            template_name="template-dev-v1",
        )
        for ri, (repo_url, base_commit) in enumerate(dev_repos, start=1)
        for ci in range(1, 14)
    ]
    holdout_clusters = [
        _make_cluster(
            f"holdout-r{ri}-c{ci:02d}",
            repo_url,
            base_commit,
            template_name="template-holdout-v1",
        )
        for ri, (repo_url, base_commit) in enumerate(holdout_repos, start=1)
        for ci in range(1, 21)
    ]
    dev_pool = {
        "schema": "rsia.cluster_pool.v1",
        "pool_id": "pool-dev-template-v1",
        "kind": "dev",
        "clusters": dev_clusters,
    }
    holdout_pool = {
        "schema": "rsia.cluster_pool.v1",
        "pool_id": "pool-holdout-template-v1",
        "kind": "holdout",
        "clusters": holdout_clusters,
    }
    return dev_pool, holdout_pool


def _build_template_budget_auth(exec_profile: dict[str, Any]) -> bytes:
    auth = {
        "schema": "rsia.budget_authorization.v1",
        "budget_line": "B-01",
        "registration_id": "g0-20270115-a",
        "attempt": 1,
        "limit_usd_micros": 720000000,
        "parts": [
            {"part": "smoke", "limit_usd_micros": 15000000},
            {"part": "pilot", "limit_usd_micros": 120000000},
            {"part": "canary", "limit_usd_micros": 6720000},
            {"part": "main", "limit_usd_micros": 578280000},
        ],
        "exec_profile_sha256": gv.jcs_sha256(exec_profile),
        "price_snapshot_sha256": "2" * 64,
        "billing_scope": None,
        "authorized_at_utc": "2027-01-15T00:00:00Z",
        "approval_presence": "unenforced",
    }
    return (json.dumps(auth, indent=2) + "\n").encode("utf-8")


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


HOST_CONFIG_PATHS = "governance/host-config-paths.txt"
HOST_CONFIG_VECTORS_PATH = (
    REPO_ROOT
    / "docs/phase2/norms/n9-evidence-interfaces/vectors/host-config-digest.json"
)


def _host_config_entries() -> list[str]:
    return (REPO_ROOT / HOST_CONFIG_PATHS).read_text(encoding="utf-8").split()


def _host_config_files() -> dict[str, bytes]:
    return {
        "hooks.json": b'{"hooks":{}}\n',
        "mcp.json": b'{"mcpServers":{}}\n',
        "moved-paths.json": (json.dumps(_host_config_entries()) + "\n").encode("utf-8"),
    }


def _write_host_config(repo_dir: Path, reg_id: str, files: dict[str, bytes]) -> Path:
    folder = repo_dir / "eval" / "runner" / "host-config" / reg_id
    folder.mkdir(parents=True, exist_ok=True)
    for name, raw in files.items():
        (folder / name).write_bytes(raw)
    return folder


CANARY_VECTORS_PATH = (
    REPO_ROOT
    / "docs/phase2/norms/n9-evidence-interfaces/vectors/canary-probe-set.json"
)


def _probe(index: int, **changes: Any) -> dict[str, Any]:
    body = json.dumps(
        {
            "max_tokens": 2000,
            "messages": [{"role": "user", "content": f"synthetic question {index}"}],
        }
    )
    return {"probe_id": f"p{index:02d}", "body": body, "answer": str(index), **changes}


def _probe_set_bytes(probes: list[Any] | None = None) -> bytes:
    if probes is None:
        probes = [_probe(i) for i in range(20)]
    doc = {"schema": "rsia.canary_probe_set.v1", "probes": probes}
    return (json.dumps(doc, indent=2) + "\n").encode("utf-8")


def _write_probe_set(repo_dir: Path, reg_id: str, raw: bytes) -> Path:
    path = repo_dir / "eval" / "gate0" / reg_id / "canary-probes.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(raw)
    return path


def _commit_all(repo_dir: Path, message: str) -> None:
    _git(repo_dir, ["add", "-A", "-f"])
    _git(repo_dir, ["commit", "-q", "-m", message])


def _build_companion_fixture_repo(repo_dir: Path) -> dict[str, Any]:
    """Create a deterministic Git fixture repo matching eval/gate0/schema/template.registration.json."""
    template_doc = gv.loads_strict_json(TEMPLATE_PATH.read_bytes())
    _git(repo_dir, ["init", "-q"])

    # 1. Grader tree
    grader_file = repo_dir / "eval" / "grader" / "grade.py"
    grader_file.parent.mkdir(parents=True, exist_ok=True)
    grader_file.write_text(TEMPLATE_GRADER_PY, encoding="utf-8")

    # 2. Disjoint dev and holdout cluster pools
    dev_pool, holdout_pool = _build_template_pools()
    _write_json(repo_dir / "eval" / "pools" / "pool-dev-template-v1.json", dev_pool)
    _write_json(
        repo_dir / "eval" / "pools" / "pool-holdout-template-v1.json", holdout_pool
    )

    # 3. Budget authorization file matching template budget_authorization_sha256
    reg_id = template_doc["registration_id"]
    auth_path = (
        repo_dir / "eval" / "gate0" / reg_id / f"budget-auth-gate0-{reg_id}.json"
    )
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    auth_path.write_bytes(_build_template_budget_auth(template_doc["exec_profile"]))

    # 4. Executor configuration directory and the list of host paths it moves
    _write_host_config(repo_dir, reg_id, _host_config_files())
    listed = repo_dir / HOST_CONFIG_PATHS
    listed.parent.mkdir(parents=True, exist_ok=True)
    listed.write_bytes((REPO_ROOT / HOST_CONFIG_PATHS).read_bytes())

    # 5. Canary probe set of the registration
    _write_probe_set(repo_dir, reg_id, _probe_set_bytes())

    _commit_all(repo_dir, "fixture baseline")
    return template_doc


def _run_cli(
    reg_path: Path, repo_root: Path, commit: str = "HEAD"
) -> tuple[int, dict[str, Any]]:
    res = subprocess.run(
        [
            sys.executable,
            str(VALIDATOR_PATH),
            str(reg_path),
            "--repo-root",
            str(repo_root),
            "--commit",
            commit,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    parsed = gv.loads_strict_json(res.stdout)
    return res.returncode, parsed


class Gate0ValidatorTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = Path(self._tmp.name) / "repo"
        self.repo.mkdir()
        self.template = _build_companion_fixture_repo(self.repo)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _validate(
        self, doc: dict[str, Any], *, repo: Path | None = None, commit: str = "HEAD"
    ) -> dict[str, Any]:
        raw = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        return gv.validate_registration_bytes(
            raw, repo_root=repo or self.repo, commit=commit
        )

    def _assert_single_class_hit(
        self,
        expected_class: str,
        payload: dict[str, Any] | bytes,
        *,
        repo: Path | None = None,
        check_cli: bool = False,
    ) -> dict[str, Any]:
        target_repo = repo or self.repo
        raw = (
            payload
            if isinstance(payload, bytes)
            else (json.dumps(payload, indent=2) + "\n").encode("utf-8")
        )
        result = gv.validate_registration_bytes(raw, repo_root=target_repo)
        self.assertFalse(
            result["valid"],
            f"expected {expected_class} rejection, got valid=True",
        )
        self.assertEqual(
            result["rejected_classes"],
            [expected_class],
            f"expected sole class [{expected_class}], got {result['rejected_classes']}: {result['errors']}",
        )
        if check_cli:
            reg_file = Path(self._tmp.name) / f"defect_{expected_class}.json"
            reg_file.write_bytes(raw)
            rc, cli_res = _run_cli(reg_file, target_repo)
            self.assertNotEqual(rc, 0)
            self.assertFalse(cli_res["valid"])
            self.assertEqual(cli_res["rejected_classes"], [expected_class])
        return result

    def _make_loopback_doc(
        self, *, host: str = "127.0.0.1", port: int = 8080, omit_ps: bool = False
    ) -> dict[str, Any]:
        doc = copy.deepcopy(self.template)
        ep = doc["exec_profile"]
        ep["endpoint_class"] = "loopback"
        ep["credential_kind"] = "local_loopback"
        netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        ep["endpoint"] = f"http://{netloc}/v1/messages"
        ep["loopback"] = {
            "weights_digest": "a" * 64,
            "runtime_digest": "b" * 64,
            "shadow_input_micros_per_mtok": 1000000,
            "shadow_output_micros_per_mtok": 5000000,
        }
        doc["cost_metric"] = (
            {"kind": "shadow_usd"}
            if omit_ps
            else {"kind": "shadow_usd", "price_snapshot": None}
        )
        doc["network_allowlist"] = [host]
        return doc

    def test_template_registration_placeholder_free_and_passes_directly(self) -> None:
        raw_text = TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertNotRegex(raw_text, r"<[^>]+>")
        self.assertNotIn("TODO", raw_text)
        self.assertNotIn("TBD", raw_text)

        api_result = gv.validate_registration_file(
            TEMPLATE_PATH, repo_root=self.repo
        )
        self.assertTrue(api_result["valid"], api_result["errors"])
        self.assertEqual(api_result["rejected_classes"], [])
        self.assertEqual(api_result["errors"], [])
        self.assertEqual(
            api_result["exec_profile_sha256"],
            gv.jcs_sha256(self.template["exec_profile"]),
        )
        self.assertEqual(
            api_result["registration_sha256"], gv.jcs_sha256(self.template)
        )

        rc, cli_res = _run_cli(TEMPLATE_PATH, self.repo)
        self.assertEqual(rc, 0)
        self.assertTrue(cli_res["valid"])
        self.assertEqual(cli_res["rejected_classes"], [])
        self.assertEqual(
            cli_res["exec_profile_sha256"], api_result["exec_profile_sha256"]
        )
        self.assertEqual(
            cli_res["registration_sha256"], api_result["registration_sha256"]
        )

    def test_schema_file_matches_top_level_contract(self) -> None:
        schema = gv.loads_strict_json(SCHEMA_PATH.read_bytes())
        self.assertEqual(set(schema["required"]), set(gv.TOP_LEVEL_KEYS))
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(
            schema["properties"]["schema"]["const"], "rsia.gate0_registration.v1"
        )

    def test_template_carries_the_current_values(self) -> None:
        delta = gv.loads_strict_json(DELTA_PATH.read_bytes())
        changes = {entry["id"]: entry for entry in delta["template_changes"]}
        model = "claude-sonnet-5-6"
        self.assertEqual(self.template["exec_profile"]["model_version_string"], model)
        self.assertEqual(
            self.template["decision_config"]["model_version_string"], model
        )
        price = self.template["cost_metric"]["price_snapshot"]
        self.assertEqual(price["input_micros_per_mtok"], 2_000_000)
        self.assertEqual(price["output_micros_per_mtok"], 10_000_000)
        want = [
            {k: v for k, v in entry.items() if k != "micros_per_mtok"}
            for entry in changes["T-05"]["required"]
        ]
        got = price["other_categories"]
        self.assertEqual(
            [{k: v for k, v in e.items() if k != "micros_per_mtok"} for e in got],
            want,
        )
        self.assertEqual(
            [e["micros_per_mtok"] for e in got], [2_500_000, 4_000_000, 100_000]
        )
        self.assertEqual(price["subset_fields"], changes["T-06"]["required"])
        self.assertIn("hook_config_sha256", self.template["exec_profile"]["harness"])
        self.assertEqual(self.template["pilot_caps"]["input_tokens"], 3_000_000)

    def test_schema_matches_validator_for_harness_category_and_input_cap(
        self,
    ) -> None:
        delta = gv.loads_strict_json(DELTA_PATH.read_bytes())
        changes = {entry["id"]: entry for entry in delta["schema_changes"]}
        props = gv.loads_strict_json(SCHEMA_PATH.read_bytes())["properties"]

        harness = props["exec_profile"]["properties"]["harness"]
        self.assertEqual(set(harness["required"]), set(gv.HARNESS_KEYS))
        self.assertEqual(set(harness["properties"]), set(gv.HARNESS_KEYS))
        self.assertEqual(
            harness["properties"]["hook_config_sha256"]["pattern"],
            changes["S-01"]["required"]["properties_add"]["hook_config_sha256"][
                "pattern"
            ],
        )

        price = props["cost_metric"]["properties"]["price_snapshot"]["oneOf"][1]
        item = price["properties"]["other_categories"]["items"]
        self.assertEqual(set(item["required"]), set(gv.OTHER_CATEGORY_KEYS))
        enum = changes["S-02"]["required"]["properties_add"]["category"]["enum"]
        self.assertEqual(item["properties"]["category"]["enum"], enum)
        self.assertEqual(gv.ALLOWED_USAGE_CATEGORIES, frozenset(enum))

        cap = props["pilot_caps"]["properties"]["input_tokens"]["maximum"]
        self.assertEqual(cap, gv.MAX_PILOT_INPUT_TOKENS)
        self.assertEqual(cap, 3_000_000)

    def test_harness_hook_config_digest(self) -> None:
        doc = copy.deepcopy(self.template)
        del doc["exec_profile"]["harness"]["hook_config_sha256"]
        self._assert_single_class_hit("R-1", doc, check_cli=True)
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["harness"]["hook_config_sha256"] = 5
        self._assert_single_class_hit("R-1", doc)
        for bad in ("", "5" * 63, "A" * 64, "5" * 64 + "\n"):
            with self.subTest(value=bad):
                doc = copy.deepcopy(self.template)
                doc["exec_profile"]["harness"]["hook_config_sha256"] = bad
                self._assert_single_class_hit("R-3", doc)

    def test_other_category_field(self) -> None:
        def with_category(value: Any) -> dict[str, Any]:
            doc = copy.deepcopy(self.template)
            entry = doc["cost_metric"]["price_snapshot"]["other_categories"][0]
            if value is None:
                del entry["category"]
            else:
                entry["category"] = value
            return doc

        self._assert_single_class_hit("R-1", with_category(None), check_cli=True)
        for bad in (5, "", "cache_write", "Cache_read"):
            with self.subTest(value=bad):
                self._assert_single_class_hit("R-1", with_category(bad))

        doc = copy.deepcopy(self.template)
        doc["cost_metric"]["price_snapshot"]["other_categories"].append(
            {
                "usage_field": "server_tool_tokens",
                "kind": "input",
                "category": "other",
                "micros_per_mtok": 1,
            }
        )
        result = self._validate(doc)
        self.assertTrue(result["valid"], result["errors"])

    def test_pilot_input_cap_boundary(self) -> None:
        for allowed in (400_000, 400_001, 3_000_000):
            with self.subTest(value=allowed):
                doc = copy.deepcopy(self.template)
                doc["pilot_caps"]["input_tokens"] = allowed
                result = self._validate(doc)
                self.assertTrue(result["valid"], result["errors"])
        doc = copy.deepcopy(self.template)
        doc["pilot_caps"]["input_tokens"] = 3_000_001
        self._assert_single_class_hit("R-13", doc, check_cli=True)

    def _host_config_doc(
        self, files: dict[str, bytes], *, digest: str | None = None
    ) -> dict[str, Any]:
        """Commit ``files`` as the configuration directory and register its digest."""
        folder = _write_host_config(self.repo, self.template["registration_id"], {})
        for stale in folder.iterdir():
            stale.unlink()
        _write_host_config(self.repo, self.template["registration_id"], files)
        _git(self.repo, ["add", "-A", "-f"])
        _git(self.repo, ["commit", "-q", "--allow-empty", "-m", "configuration"])
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["harness"]["hook_config_sha256"] = (
            digest or gv.host_config_digest(files)
        )
        # The authorization file binds the exec_profile digest; write the matching one.
        reg = self.template["registration_id"]
        raw = _build_template_budget_auth(doc["exec_profile"])
        (self.repo / "eval" / "gate0" / reg / f"budget-auth-gate0-{reg}.json").write_bytes(raw)
        _git(self.repo, ["add", "-A", "-f"])
        _git(self.repo, ["commit", "-q", "--allow-empty", "-m", "authorization"])
        doc["budget_authorization_sha256"] = hashlib.sha256(raw).hexdigest()
        return doc

    def test_template_digest_is_that_of_the_fixture_configuration(self) -> None:
        self.assertEqual(
            self.template["exec_profile"]["harness"]["hook_config_sha256"],
            gv.host_config_digest(_host_config_files()),
        )

    def test_r18_digest_matches_published_vector(self) -> None:
        vectors = gv.loads_strict_json(HOST_CONFIG_VECTORS_PATH.read_bytes())
        case = vectors["cases"][0]
        files = {
            entry["path"]: bytes.fromhex(entry["content_hex"])
            for entry in case["files"]
        }
        self.assertEqual(gv.host_config_digest(files), case["expected"])
        preimage = [
            {"path": name, "sha256": hashlib.sha256(files[name]).hexdigest()}
            for name in sorted(files)
        ]
        self.assertEqual(gv.jcs_bytes(preimage).hex(), case["canonical_hex"])
        for reject in vectors["rejects"]:
            if reject.get("expected") == "not_canonical_preimage":
                self.assertNotEqual(gv.jcs_sha256(reject["input"]), case["expected"])

        # The vector's moved-paths file lists one entry, so the list matches it.
        (self.repo / HOST_CONFIG_PATHS).write_text(
            "".join(f"{e}\n" for e in json.loads(files["moved-paths.json"])),
            encoding="utf-8",
        )
        doc = self._host_config_doc(files, digest=case["expected"])
        result = self._validate(doc)
        self.assertTrue(result["valid"], result["errors"])

        extra = dict(files, **{"z.json": b"{}\n"})
        missing = {k: v for k, v in files.items() if k != "moved-paths.json"}
        with self.subTest(case="extra_file"):
            # Keep hook_config_sha256 equal to the valid 3-file digest so
            # rejection must come from the exact directory-entry check (plan2:G0-01).
            extra_res = self._assert_single_class_hit(
                "R-18",
                self._host_config_doc(extra, digest=case["expected"]),
            )
            self.assertTrue(
                any("must hold exactly" in err["message"] for err in extra_res["errors"]),
                extra_res["errors"],
            )
        with self.subTest(case="missing_file"):
            self._assert_single_class_hit("R-18", self._host_config_doc(missing))

    def test_r18_configuration_directory(self) -> None:
        good = _host_config_files()
        result = self._validate(self._host_config_doc(good))
        self.assertTrue(result["valid"], result["errors"])
        entries = _host_config_entries()
        more = dict(
            good,
            **{"moved-paths.json": json.dumps(entries + ["extra/"]).encode("utf-8")},
        )
        result = self._validate(self._host_config_doc(more))
        self.assertTrue(result["valid"], result["errors"])

        def moved(value: bytes) -> dict[str, bytes]:
            return dict(good, **{"moved-paths.json": value})

        bad_files = {
            "extra_file": dict(good, **{"notes.txt": b"x\n"}),
            "missing_hooks": {k: v for k, v in good.items() if k != "hooks.json"},
            "missing_mcp": {k: v for k, v in good.items() if k != "mcp.json"},
            "no_directory": {},
            "arm_in_hooks": dict(good, **{"hooks.json": b'{"a":"mem_min"}\n'}),
            "arm_in_mcp_key": dict(good, **{"mcp.json": b'{"no_mem_matched":1}\n'}),
            "arm_escaped": dict(good, **{"mcp.json": b'{"a":"mem\\u005fmin"}\n'}),
            "entry_missing": moved(json.dumps(entries[1:]).encode("utf-8")),
            "entry_altered": moved(
                json.dumps([entries[0].rstrip("/")] + entries[1:]).encode("utf-8")
            ),
            "not_json": moved("\n".join(entries).encode("utf-8")),
            "not_a_list": moved(json.dumps({"paths": entries}).encode("utf-8")),
            "not_strings": moved(json.dumps(entries + [1]).encode("utf-8")),
        }
        good_digest = gv.host_config_digest(good)
        for name, files in bad_files.items():
            with self.subTest(case=name):
                # Keep hook_config_sha256 equal to the valid 3-file digest for
                # extra_file so rejection exercises the exact 3-file listing gate.
                digest = good_digest if name == "extra_file" else None
                res = self._assert_single_class_hit(
                    "R-18",
                    self._host_config_doc(files, digest=digest),
                    check_cli=name == "extra_file",
                )
                if name == "extra_file":
                    self.assertTrue(
                        any("must hold exactly" in err["message"] for err in res["errors"]),
                        res["errors"],
                    )

        with self.subTest(case="digest_differs"):
            doc = self._host_config_doc(good, digest="0" * 64)
            self._assert_single_class_hit("R-18", doc, check_cli=True)

    def test_r18_reads_the_registration_commit_and_fails_closed(self) -> None:
        doc = copy.deepcopy(self.template)
        folder = _write_host_config(self.repo, doc["registration_id"], {})
        (folder / "hooks.json").write_bytes(b"{}\n")
        result = self._validate(doc)
        self.assertTrue(result["valid"], result["errors"])
        (folder / "hooks.json").write_bytes(_host_config_files()["hooks.json"])

        (folder / "mcp.json").unlink()
        os.symlink("hooks.json", folder / "mcp.json")
        files = dict(_host_config_files())
        files["mcp.json"] = b"hooks.json"
        doc["exec_profile"]["harness"]["hook_config_sha256"] = gv.host_config_digest(files)
        _commit_all(self.repo, "symlinked file")
        self.assertIn("R-18", self._validate(doc)["rejected_classes"])

        _git(self.repo, ["rm", "-q", HOST_CONFIG_PATHS])
        _git(self.repo, ["commit", "-q", "-m", "drop the list"])
        result = self._validate(self.template, commit="HEAD")
        self.assertIn("R-18", result["rejected_classes"])

    def test_r19_cache_categories(self) -> None:
        def edited(change) -> dict[str, Any]:
            doc = copy.deepcopy(self.template)
            change(doc["cost_metric"]["price_snapshot"]["other_categories"])
            return doc

        for index, category in enumerate(
            ("cache_write_5m", "cache_write_1h", "cache_read")
        ):
            with self.subTest(category=category, case="absent"):
                doc = edited(lambda items: items.pop(index))
                self._assert_single_class_hit("R-19", doc, check_cli=index == 0)
            with self.subTest(category=category, case="twice"):
                doc = edited(
                    lambda items: items.append(
                        dict(items[index], usage_field="another_field_tokens")
                    )
                )
                self._assert_single_class_hit("R-19", doc)
            with self.subTest(category=category, case="output"):
                doc = edited(lambda items: items[index].__setitem__("kind", "output"))
                self._assert_single_class_hit("R-19", doc)

        # Order is free, and any number of "other" entries of either kind may follow.
        doc = edited(lambda items: items.reverse())
        for kind in ("input", "output"):
            doc["cost_metric"]["price_snapshot"]["other_categories"].append(
                {
                    "usage_field": f"other_{kind}_tokens",
                    "kind": kind,
                    "category": "other",
                    "micros_per_mtok": 1,
                }
            )
        result = self._validate(doc)
        self.assertTrue(result["valid"], result["errors"])

        # Only usd registrations carry these categories.
        result = self._validate(self._make_loopback_doc())
        self.assertNotIn("R-19", result["rejected_classes"])

    def _probe_doc(self, raw: bytes | None, *, digest: str | None = None) -> dict:
        """Commit ``raw`` as the probe set (None removes it) and register its digest."""
        reg = self.template["registration_id"]
        path = _write_probe_set(self.repo, reg, raw or b"")
        if raw is None:
            path.unlink()
        _git(self.repo, ["add", "-A", "-f"])
        _git(self.repo, ["commit", "-q", "--allow-empty", "-m", "probe set"])
        doc = copy.deepcopy(self.template)
        if raw is not None:
            doc["canary"]["probe_set_sha256"] = digest or hashlib.sha256(raw).hexdigest()
        return doc

    def test_template_digest_is_that_of_the_fixture_probe_set(self) -> None:
        self.assertEqual(
            self.template["canary"]["probe_set_sha256"],
            hashlib.sha256(_probe_set_bytes()).hexdigest(),
        )

    def test_probe_body_checks_match_published_vectors(self) -> None:
        vectors = gv.loads_strict_json(CANARY_VECTORS_PATH.read_bytes())
        for case in vectors["body_cases"]:
            with self.subTest(case=case["name"]):
                defects = gv.canary.probe_body_defects(case["body"])
                self.assertEqual(defects == [], case["accepted"], defects)
        oversize = {
            case["name"]
            for case in vectors["body_cases"]
            if gv.canary.probe_body_too_large(case["body"])
        }
        self.assertEqual(oversize, {"bytes_3901", "multibyte_3901"})

    def test_r20_digest_and_count_match_published_vectors(self) -> None:
        vectors = gv.loads_strict_json(CANARY_VECTORS_PATH.read_bytes())
        for case in vectors["cases"]:
            data = case["input"]
            content = bytes.fromhex(data["file_content_hex"])
            digest_holds = (
                gv.canary.probe_set_digest(content) == data["registered_sha256"]
            )
            raw = _probe_set_bytes([_probe(i) for i in range(data["probe_count"])])
            defects = gv.canary.probe_set_defects(raw)
            with self.subTest(case=case["name"]):
                self.assertEqual(
                    digest_holds and not defects, case["expected_class"] is None
                )
                registered = (
                    hashlib.sha256(raw).hexdigest() if digest_holds else "0" * 64
                )
                doc = self._probe_doc(raw, digest=registered)
                if case["expected_class"] is None:
                    result = self._validate(doc)
                    self.assertTrue(result["valid"], result["errors"])
                else:
                    self._assert_single_class_hit(case["expected_class"], doc)

    def test_r20_probe_set_file(self) -> None:
        good = [_probe(i) for i in range(20)]

        def first(**changes: Any) -> bytes:
            return _probe_set_bytes([_probe(0, **changes), *good[1:]])

        def without(key: str) -> bytes:
            entry = {k: v for k, v in good[0].items() if k != key}
            return _probe_set_bytes([entry, *good[1:]])

        text = _probe_set_bytes().decode("utf-8")
        bad = {
            "not_utf8": b"\xff",
            "not_json": b"{",
            "not_object": b"[]",
            "nan": text.replace('"0"', "NaN").encode("utf-8"),
            "duplicate_key": text.replace(
                '"probes":', '"probes": [], "probes":', 1
            ).encode("utf-8"),
            "extra_top_key": text.replace('"schema"', '"x": 1, "schema"', 1).encode(
                "utf-8"
            ),
            "other_schema": text.replace(
                "canary_probe_set.v1", "canary_probe_set.v2"
            ).encode("utf-8"),
            "probes_not_list": b'{"schema":"rsia.canary_probe_set.v1","probes":{}}',
            "probe_not_object": _probe_set_bytes(["x", *good[1:]]),
            "probe_extra_key": first(note="x"),
            "probe_without_answer": without("answer"),
            "empty_answer": first(answer=""),
            "number_answer": first(answer=1),
            "empty_id": first(probe_id=""),
            "lone_surrogate": first(answer="\ud800"),
            "repeated_id": first(probe_id="p01"),
            "nineteen": _probe_set_bytes(good[:19]),
            "twenty_one": _probe_set_bytes([*good, _probe(20)]),
            "body_not_json": first(body="{"),
            "body_duplicate_key": first(body='{"max_tokens":4000,"max_tokens":2000}'),
            "body_too_deep": first(body="[" * 100_000),
            "body_over_limit": first(
                body=json.dumps({"max_tokens": 2000, "x": "a" * 3900})
            ),
            "body_cache_marker": first(body='{"max_tokens":2000,"a":[{"CACHE":1}]}'),
            "body_output_cap": first(body='{"max_tokens":2001}'),
            "body_float_cap": first(body='{"max_tokens":2000.0}'),
        }
        for name, raw in bad.items():
            with self.subTest(case=name):
                self._assert_single_class_hit(
                    "R-20", self._probe_doc(raw), check_cli=name == "body_over_limit"
                )
        with self.subTest(case="missing"):
            self._assert_single_class_hit("R-20", self._probe_doc(None), check_cli=True)
        with self.subTest(case="digest_differs"):
            self._assert_single_class_hit(
                "R-20", self._probe_doc(_probe_set_bytes(), digest="0" * 64)
            )
        result = self._validate(self._probe_doc(_probe_set_bytes()))
        self.assertTrue(result["valid"], result["errors"])

    def test_r20_reads_a_regular_file_at_the_registration_commit(self) -> None:
        reg = self.template["registration_id"]
        path = _write_probe_set(self.repo, reg, b"{")
        result = self._validate(self.template)
        self.assertTrue(result["valid"], result["errors"])
        path.unlink()
        os.symlink("elsewhere.json", path)
        _commit_all(self.repo, "symlinked probe set")
        doc = copy.deepcopy(self.template)
        doc["canary"]["probe_set_sha256"] = hashlib.sha256(b"elsewhere.json").hexdigest()
        self._assert_single_class_hit("R-20", doc)

    def test_cloud_usd_and_explicit_sampling_and_dual_same_vendor_terms_pass(
        self,
    ) -> None:
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["endpoint_class"] = "cloud"
        doc["exec_profile"]["credential_kind"] = "cloud_provider"
        doc["exec_profile"]["effort"] = "high"
        doc["exec_profile"]["sampling"] = {
            "mode": "explicit",
            "params": {"temperature": 0, "top_p": 1.0},
        }
        doc["terms_snapshot"] = [
            {
                "vendor": "same-vendor-example",
                "url": "https://vendor.example.com/model-terms",
                "retrieved_at_utc": "2027-01-15T00:00:00Z",
                "sha256": "3" * 64,
                "source_grade": "first_hand",
            },
            {
                "vendor": "same-vendor-example",
                "url": "https://vendor.example.com/harness-terms",
                "retrieved_at_utc": "2027-01-15T00:00:00Z",
                "sha256": "4" * 64,
                "source_grade": "first_hand",
            },
        ]
        _git(
            self.repo,
            ["tag", "-a", "eval-config-gate0-g0-prior-1-main", "-m", "prior main 1"],
            timestamp="1700000100 +0000",
        )
        _git(
            self.repo,
            ["tag", "-a", "eval-config-gate0-g0-prior-2-main", "-m", "prior main 2"],
            timestamp="1700000200 +0000",
        )
        doc["attempt_index"] = 3
        doc["exploratory"] = True
        doc["deletion_due_days"] = 3
        res = self._validate(doc)
        self.assertTrue(res["valid"], res["errors"])

    def test_loopback_shadow_usd_ipv4_and_ipv6_pass(self) -> None:
        for host, port, omit_ps in (
            ("127.0.0.1", 8080, False),
            ("::1", 11434, True),
        ):
            with self.subTest(host=host, omit_ps=omit_ps):
                doc = self._make_loopback_doc(
                    host=host, port=port, omit_ps=omit_ps
                )
                res = self._validate(doc)
                self.assertTrue(res["valid"], res["errors"])

    def test_exposure_set_union_across_exposure_files_and_gate0_outcomes(self) -> None:
        # Add eval/exposure/*.json, reports/gate0/*/outcomes.json, outcomes.jsonl,
        # plus non-outcome files that must be ignored.
        _write_json(
            self.repo / "eval" / "exposure" / "a2-l1-20270201-a.json",
            [
                {
                    "cluster_id": "exp-c01",
                    "registration_id": "a2-l1-20270201-a",
                    "level": "l1",
                    "arm": "A",
                    "candidate_id": None,
                    "run_index": 1,
                    "arm_run_id": "0" * 32,
                    "recorded_at_utc": "2027-02-01T00:00:00Z",
                }
            ],
        )
        _write_json(
            self.repo / "reports" / "gate0" / "g0-20270101-a" / "outcomes.json",
            {"outcomes": [{"cluster_id": "exp-c02"}, {"cluster_id": "exp-c01"}]},
        )
        _write_json(
            self.repo / "reports" / "gate0" / "g0-20270103-a" / "outcomes.json",
            [{"cluster_id": "exp-c04"}],
        )
        jsonl_path = (
            self.repo / "reports" / "gate0" / "g0-20270102-a" / "outcomes.jsonl"
        )
        jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        jsonl_path.write_text(
            '{"cluster_id": "exp-c03"}\n\n{"cluster_id": "exp-c02"}\n',
            encoding="utf-8",
        )
        _write_json(
            self.repo / "reports" / "gate0" / "g0-20270101-a" / "deletion-receipt.json",
            {"registration_id": "g0-20270101-a", "cluster_id": "must-be-ignored"},
        )
        _git(self.repo, ["add", "."])
        _git(self.repo, ["commit", "-q", "-m", "add exposure and outcomes"])

        doc = copy.deepcopy(self.template)
        # Old empty exposure digest must now fail solely with R-12
        self._assert_single_class_hit("R-12", doc)

        # Updating exposure_set_sha256 to the exact 4-element union digest must pass
        doc["sampler_commitment"]["exposure_set_sha256"] = gv.pool_digest(
            ["exp-c03", "exp-c01", "exp-c04", "exp-c02"]
        )
        res = self._validate(doc)
        self.assertTrue(res["valid"], res["errors"])

    def test_all_17_rejection_classes_strictly_single_class_hit(self) -> None:
        """Every class R-1..R-17 has a dedicated defect fixture hitting ONLY [R-k] via API and CLI."""
        # R-1: duplicate key in raw JSON
        r1_raw = b'{"schema": "rsia.gate0_registration.v1", "schema": "rsia.gate0_registration.v1"}'
        self._assert_single_class_hit("R-1", r1_raw, check_cli=True)

        # R-2: profile != quality_gain
        r2 = copy.deepcopy(self.template)
        r2["profile"] = "noninferior_savings"
        self._assert_single_class_hit("R-2", r2, check_cli=True)

        # R-3: exec_profile basic format (harness.version_exact == "latest")
        r3 = copy.deepcopy(self.template)
        r3["exec_profile"]["harness"]["version_exact"] = "latest"
        self._assert_single_class_hit("R-3", r3, check_cli=True)

        # R-4: credential_kind disallowed / mismatched
        r4 = copy.deepcopy(self.template)
        r4["exec_profile"]["credential_kind"] = "oauth_session"
        self._assert_single_class_hit("R-4", r4, check_cli=True)

        # R-5: terms_snapshot source_grade != first_hand
        r5 = copy.deepcopy(self.template)
        r5["terms_snapshot"][1]["source_grade"] = "second_hand"
        self._assert_single_class_hit("R-5", r5, check_cli=True)

        # R-6: restricted host_class (codex), keeping decision_config matched so R-8 does not trigger
        r6 = copy.deepcopy(self.template)
        r6["exec_profile"]["host_class"] = "codex"
        r6["decision_config"]["host_class"] = "codex"
        self._assert_single_class_hit("R-6", r6, check_cli=True)

        # R-7: non-loopback http:// endpoint (host still in allowlist)
        r7 = copy.deepcopy(self.template)
        r7["exec_profile"]["endpoint"] = "http://api.example.com/v1/messages"
        self._assert_single_class_hit("R-7", r7, check_cli=True)

        # R-8: decision_config != exec_profile
        r8 = copy.deepcopy(self.template)
        r8["decision_config"]["model_version_string"] = "other-model-2027"
        self._assert_single_class_hit("R-8", r8, check_cli=True)

        # R-9: attempt_index > max_attempts_M while exploratory == false
        r9 = copy.deepcopy(self.template)
        r9["attempt_index"] = 3
        r9["exploratory"] = False
        self._assert_single_class_hit("R-9", r9, check_cli=True)

        # R-10: usd with null price_snapshot
        r10 = copy.deepcopy(self.template)
        r10["cost_metric"] = {"kind": "usd", "price_snapshot": None}
        self._assert_single_class_hit("R-10", r10, check_cli=True)

        # R-11: n != 80
        r11 = copy.deepcopy(self.template)
        r11["n"] = 40
        self._assert_single_class_hit("R-11", r11, check_cli=True)

        # R-12: dev_pool_sha256 mismatch
        r12 = copy.deepcopy(self.template)
        r12["sampler_commitment"]["dev_pool_sha256"] = "0" * 64
        self._assert_single_class_hit("R-12", r12, check_cli=True)

        # R-13: pilot_caps exceeds initial cap
        r13 = copy.deepcopy(self.template)
        r13["pilot_caps"]["spend_usd_micros"] = 120_000_001
        self._assert_single_class_hit("R-13", r13, check_cli=True)

        # R-14: budget_authorization_sha256 mismatch
        r14 = copy.deepcopy(self.template)
        r14["budget_authorization_sha256"] = "f" * 64
        self._assert_single_class_hit("R-14", r14, check_cli=True)

        # R-15: wildcard in network_allowlist (keeping endpoint host present)
        r15 = copy.deepcopy(self.template)
        r15["network_allowlist"] = ["api.example.com", "*.example.com"]
        self._assert_single_class_hit("R-15", r15, check_cli=True)

        # R-16: arms != ["no_mem_matched", "mem_min"]
        r16 = copy.deepcopy(self.template)
        r16["arms"] = ["mem_min", "no_mem_matched"]
        self._assert_single_class_hit("R-16", r16, check_cli=True)

        # R-17: grader.tree_sha mismatch
        r17 = copy.deepcopy(self.template)
        r17["grader"]["tree_sha"] = "0" * 40
        self._assert_single_class_hit("R-17", r17, check_cli=True)

    def test_r1_additional_structural_and_type_defects(self) -> None:
        # Invalid JSON syntax
        self._assert_single_class_hit("R-1", b"{not json")
        # NaN / Infinity
        nan_doc = json.dumps(self.template).replace("32000", "NaN").encode("utf-8")
        self._assert_single_class_hit("R-1", nan_doc)
        inf_doc = json.dumps(self.template).replace("32000", "Infinity").encode("utf-8")
        self._assert_single_class_hit("R-1", inf_doc)

        # Unknown key
        doc = copy.deepcopy(self.template)
        doc["unexpected_key"] = 1
        self._assert_single_class_hit("R-1", doc)

        # Missing required key
        doc = copy.deepcopy(self.template)
        del doc["arms"]
        self._assert_single_class_hit("R-1", doc)

        # bool passed for int
        for field in ("n", "deletion_due_days", "attempt_index"):
            doc = copy.deepcopy(self.template)
            doc[field] = True
            self._assert_single_class_hit("R-1", doc)

        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["max_output_tokens"] = True
        self._assert_single_class_hit("R-1", doc)

        doc = copy.deepcopy(self.template)
        doc["grader"]["timeout_secs"] = False
        self._assert_single_class_hit("R-1", doc)

        # float passed for int
        doc = copy.deepcopy(self.template)
        doc["n"] = 80.0
        self._assert_single_class_hit("R-1", doc)

        # Non-object/non-null loopback
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["loopback"] = "invalid"
        self._assert_single_class_hit("R-1", doc)

        # Wrong schema / bad registration_id / bad algorithm / bad canary / bad eval_root / bad pilot_caps <= 0
        mutations: list[tuple[str, Any]] = [
            ("schema", "rsia.gate0_registration.v2"),
            ("registration_id", "../escape"),
            ("registration_id", "g0-bad.lock"),
            ("credential_injection", "env_var"),
            ("eval_root", "relative/path"),
            ("eval_root", str(self.repo / "runs")),
            ("deletion_due_days", 0),
            ("deletion_due_days", 8),
            ("signflip_seed_sha256", "not-a-hex-digest"),
        ]
        for key, value in mutations:
            with self.subTest(key=key, value=value):
                doc = copy.deepcopy(self.template)
                doc[key] = value
                self._assert_single_class_hit("R-1", doc)

        doc = copy.deepcopy(self.template)
        doc["sampler_commitment"]["algorithm"] = "rsia.sampler.other.v1"
        self._assert_single_class_hit("R-1", doc)

        doc = copy.deepcopy(self.template)
        doc["canary"]["probes"] = 10
        self._assert_single_class_hit("R-1", doc)

        doc = copy.deepcopy(self.template)
        doc["pilot_caps"]["output_tokens"] = 0
        self._assert_single_class_hit("R-1", doc)

    def test_r3_exec_profile_format_defects(self) -> None:
        cases: list[tuple[str, Any]] = [
            ("range_caret", lambda ep: ep["harness"].__setitem__("version_exact", "^2.1.0")),
            ("range_tilde", lambda ep: ep["harness"].__setitem__("version_exact", "~2.1.12")),
            ("range_gte", lambda ep: ep["harness"].__setitem__("version_exact", ">=2.0.0")),
            ("wildcard_star", lambda ep: ep["harness"].__setitem__("version_exact", "2.1.*")),
            ("wildcard_x", lambda ep: ep["harness"].__setitem__("version_exact", "2.1.x")),
            ("empty_harness_name", lambda ep: ep["harness"].__setitem__("name", "  ")),
            ("bad_host_class_chars", lambda ep: ep.__setitem__("host_class", "Claude_Code")),
            ("empty_model", lambda ep: ep.__setitem__("model_version_string", "")),
            ("effort_over_32_bytes", lambda ep: ep.__setitem__("effort", "e" * 33)),
            (
                "vendor_default_with_params",
                lambda ep: ep.__setitem__(
                    "sampling", {"mode": "vendor_default", "params": {"temperature": 0}}
                ),
            ),
            (
                "explicit_empty_params",
                lambda ep: ep.__setitem__("sampling", {"mode": "explicit", "params": {}}),
            ),
            (
                "explicit_missing_params",
                lambda ep: ep.__setitem__("sampling", {"mode": "explicit"}),
            ),
            (
                "unknown_sampling_mode",
                lambda ep: ep.__setitem__("sampling", {"mode": "auto"}),
            ),
            ("bad_toolset_digest", lambda ep: ep.__setitem__("toolset_digest", "A" * 64)),
            ("empty_context_mgmt", lambda ep: ep.__setitem__("context_management", "")),
            ("zero_max_output_tokens", lambda ep: ep.__setitem__("max_output_tokens", 0)),
        ]
        for name, mutate in cases:
            with self.subTest(case=name):
                doc = copy.deepcopy(self.template)
                mutate(doc["exec_profile"])
                self._assert_single_class_hit("R-3", doc)

    def test_r4_r5_r6_r7_r8_edge_cases(self) -> None:
        # R-4: mismatched allowed credential_kind
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["credential_kind"] = "cloud_provider"
        self._assert_single_class_hit("R-4", doc)

        # R-5: fewer than 2 entries, duplicate (vendor, url), bad calendar date
        doc = copy.deepcopy(self.template)
        doc["terms_snapshot"] = doc["terms_snapshot"][:1]
        self._assert_single_class_hit("R-5", doc)

        doc = copy.deepcopy(self.template)
        doc["terms_snapshot"][1] = copy.deepcopy(doc["terms_snapshot"][0])
        self._assert_single_class_hit("R-5", doc)

        doc = copy.deepcopy(self.template)
        doc["terms_snapshot"][0]["retrieved_at_utc"] = "2027-02-30T00:00:00Z"
        self._assert_single_class_hit("R-5", doc)

        # R-6: antigravity
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["host_class"] = "antigravity"
        doc["decision_config"]["host_class"] = "antigravity"
        self._assert_single_class_hit("R-6", doc)

        # R-7: non-null loopback on api
        doc = copy.deepcopy(self.template)
        doc["exec_profile"]["loopback"] = {
            "weights_digest": "a" * 64,
            "runtime_digest": "b" * 64,
            "shadow_input_micros_per_mtok": 1000,
            "shadow_output_micros_per_mtok": 2000,
        }
        self._assert_single_class_hit("R-7", doc)

        # R-7: loopback=null when endpoint_class=='loopback'
        doc = self._make_loopback_doc()
        doc["exec_profile"]["loopback"] = None
        self._assert_single_class_hit("R-7", doc)

        # R-7: incomplete loopback object when endpoint_class=='loopback'
        doc = self._make_loopback_doc()
        del doc["exec_profile"]["loopback"]["runtime_digest"]
        self._assert_single_class_hit("R-7", doc)

        # R-7: loopback endpoint missing port
        doc = self._make_loopback_doc()
        doc["exec_profile"]["endpoint"] = "http://127.0.0.1/v1/messages"
        self._assert_single_class_hit("R-7", doc)

        # R-7: endpoint host not in network_allowlist
        doc = copy.deepcopy(self.template)
        doc["network_allowlist"] = ["registry.npmjs.org"]
        self._assert_single_class_hit("R-7", doc)

        # R-7: loopback ::1 endpoint not in ["127.0.0.1"] allowlist
        doc = self._make_loopback_doc(host="::1")
        doc["network_allowlist"] = ["127.0.0.1"]
        self._assert_single_class_hit("R-7", doc)

        # R-8: host_class mismatch
        doc = copy.deepcopy(self.template)
        doc["decision_config"]["host_class"] = "other-host"
        self._assert_single_class_hit("R-8", doc)

    def test_r9_earliest_pilot_tag_consistency_and_bounds(self) -> None:
        # Invalid max_attempts_M = 4
        doc = copy.deepcopy(self.template)
        doc["max_attempts_M"] = 4
        self._assert_single_class_hit("R-9", doc)

        # attempt_index = 0
        doc = copy.deepcopy(self.template)
        doc["attempt_index"] = 0
        self._assert_single_class_hit("R-9", doc)

        # Create two annotated pilot tags with distinct tagger timestamps:
        # earliest (t=1700000100) has max_attempts_M=3; later (t=1700000200) has max_attempts_M=2.
        reg1 = copy.deepcopy(self.template)
        reg1["registration_id"] = "g0-20270101-a"
        reg1["max_attempts_M"] = 3
        _write_json(
            self.repo / "eval" / "gate0" / "g0-20270101-a" / "registration.json",
            reg1,
        )
        _git(self.repo, ["add", "."], timestamp="1700000100 +0000")
        _git(
            self.repo,
            ["commit", "-q", "-m", "earliest pilot reg"],
            timestamp="1700000100 +0000",
        )
        _git(
            self.repo,
            [
                "tag",
                "-a",
                "eval-config-gate0-g0-20270101-a-pilot",
                "-m",
                "pilot 1",
            ],
            timestamp="1700000100 +0000",
        )

        reg2 = copy.deepcopy(self.template)
        reg2["registration_id"] = "g0-20270102-a"
        reg2["max_attempts_M"] = 2
        _write_json(
            self.repo / "eval" / "gate0" / "g0-20270102-a" / "registration.json",
            reg2,
        )
        _git(self.repo, ["add", "."], timestamp="1700000200 +0000")
        _git(
            self.repo,
            ["commit", "-q", "-m", "later pilot reg"],
            timestamp="1700000200 +0000",
        )
        _git(
            self.repo,
            [
                "tag",
                "-a",
                "eval-config-gate0-g0-20270102-a-pilot",
                "-m",
                "pilot 2",
            ],
            timestamp="1700000200 +0000",
        )

        # Template declares max_attempts_M=2 != earliest pilot tag's 3 -> solely R-9
        self._assert_single_class_hit("R-9", self.template)

        # Matching earliest pilot tag's M=3 passes
        aligned = copy.deepcopy(self.template)
        aligned["max_attempts_M"] = 3
        res = self._validate(aligned)
        self.assertTrue(res["valid"], res["errors"])

    def test_r9_attempt_index_matches_prior_main_tags(self) -> None:
        # 0 main tags: attempt_index=1 passes, attempt_index=2 fails solely R-9.
        doc = copy.deepcopy(self.template)
        doc["attempt_index"] = 1
        res = self._validate(doc)
        self.assertTrue(res["valid"], res["errors"])

        bad = copy.deepcopy(self.template)
        bad["attempt_index"] = 2
        self._assert_single_class_hit("R-9", bad, check_cli=True)

        # Unrelated tags (pilot, non-gate0 main) do not change the count.
        _git(
            self.repo,
            ["tag", "-a", "eval-config-v2.1-main", "-m", "funnel main"],
            timestamp="1700000050 +0000",
        )
        res = self._validate(doc)
        self.assertTrue(res["valid"], res["errors"])

        # 1 prior main tag (own main tag not yet created): attempt_index must be 2.
        _git(
            self.repo,
            ["tag", "-a", "eval-config-gate0-g0-20270101-a-main", "-m", "attempt 1 main"],
            timestamp="1700000100 +0000",
        )
        self._assert_single_class_hit("R-9", doc)

        attempt2 = copy.deepcopy(self.template)
        attempt2["attempt_index"] = 2
        res = self._validate(attempt2)
        self.assertTrue(res["valid"], res["errors"])

        # Exploratory attempt_index=3 still rejected when only 1 prior main tag exists.
        too_high = copy.deepcopy(self.template)
        too_high["attempt_index"] = 3
        too_high["exploratory"] = True
        self._assert_single_class_hit("R-9", too_high)

        # Once own main tag exists (t=200) and a later registration's main tag exists (t=300),
        # re-validating own registration excludes both own main tag and later main tags.
        own_reg = attempt2["registration_id"]
        _git(
            self.repo,
            ["tag", "-a", f"eval-config-gate0-{own_reg}-main", "-m", "own attempt 2 main"],
            timestamp="1700000200 +0000",
        )
        _git(
            self.repo,
            ["tag", "-a", "eval-config-gate0-g0-20270301-c-main", "-m", "later attempt 3 main"],
            timestamp="1700000300 +0000",
        )
        res = self._validate(attempt2)
        self.assertTrue(res["valid"], res["errors"])

        # Wrong attempt_index when own main tag exists fails solely R-9.
        wrong_after_own = copy.deepcopy(attempt2)
        wrong_after_own["attempt_index"] = 1
        self._assert_single_class_hit("R-9", wrong_after_own)

        # Re-validating attempt 1 after attempt 1 and later main tags exist passes for attempt_index=1.
        first_reg = copy.deepcopy(self.template)
        first_reg["registration_id"] = "g0-20270101-a"
        first_reg["attempt_index"] = 1
        first_auth_obj = json.loads(
            (
                self.repo
                / "eval"
                / "gate0"
                / own_reg
                / f"budget-auth-gate0-{own_reg}.json"
            ).read_text(encoding="utf-8")
        )
        first_auth_obj["registration_id"] = "g0-20270101-a"
        first_auth_path = (
            self.repo / "eval" / "gate0" / "g0-20270101-a" / "budget-auth-gate0-g0-20270101-a.json"
        )
        _write_json(first_auth_path, first_auth_obj)
        first_reg["budget_authorization_sha256"] = hashlib.sha256(
            first_auth_path.read_bytes()
        ).hexdigest()
        (self.repo / "eval" / "gate0" / "g0-20270101-a" / "canary-probes.json").write_bytes(
            (self.repo / "eval" / "gate0" / own_reg / "canary-probes.json").read_bytes()
        )
        src_hc = self.repo / "eval" / "runner" / "host-config" / own_reg
        dst_hc = self.repo / "eval" / "runner" / "host-config" / "g0-20270101-a"
        dst_hc.mkdir(parents=True, exist_ok=True)
        for hc_file in src_hc.iterdir():
            (dst_hc / hc_file.name).write_bytes(hc_file.read_bytes())
        _git(self.repo, ["add", "."], timestamp="1700000350 +0000")
        _git(self.repo, ["commit", "-q", "-m", "add attempt 1 fixtures"], timestamp="1700000350 +0000")
        res = self._validate(first_reg)
        self.assertTrue(res["valid"], res["errors"])

        # Lightweight main tag (lacking taggerdate) fails closed (R-9) -- never falls back to commit timestamp.
        # Note: commit timestamp is later than own_ts (1700000350 > 1700000200), so falling back to
        # creatordate would falsely classify it as a later tag and let attempt2 pass!
        _git(
            self.repo,
            ["tag", "eval-config-gate0-g0-20270201-lw-main"],
            timestamp="1700000050 +0000",
        )
        lw_res = self._assert_single_class_hit("R-9", attempt2)
        self.assertTrue(
            any("taggerdate" in err["message"] for err in lw_res["errors"]),
            lw_res["errors"],
        )
        _git(self.repo, ["tag", "-d", "eval-config-gate0-g0-20270201-lw-main"])

        # Lightweight main tag also fails closed when own main tag does not yet exist!
        no_own_reg = copy.deepcopy(self.template)
        no_own_reg["registration_id"] = "g0-20270401-new"
        no_own_reg["attempt_index"] = 5
        no_own_reg["exploratory"] = True
        _git(
            self.repo,
            ["tag", "eval-config-gate0-g0-20270201-lw2-main"],
            timestamp="1700000050 +0000",
        )
        lw2_res = self._validate(no_own_reg)
        self.assertFalse(lw2_res["valid"])
        self.assertTrue(
            any(err["class"] == "R-9" and "taggerdate" in err["message"] for err in lw2_res["errors"]),
            lw2_res["errors"],
        )
        _git(self.repo, ["tag", "-d", "eval-config-gate0-g0-20270201-lw2-main"])

        # Same-second timestamp tie between own main tag and another main tag fails closed (R-9).
        _git(
            self.repo,
            ["tag", "-a", "eval-config-gate0-g0-20270201-tie-main", "-m", "tie main"],
            timestamp="1700000200 +0000",
        )
        self._assert_single_class_hit("R-9", attempt2)
        _git(self.repo, ["tag", "-d", "eval-config-gate0-g0-20270201-tie-main"])

        # Malformed main tag registration_id fails closed (R-9) even when later than own tag.
        _git(
            self.repo,
            ["tag", "-a", "eval-config-gate0--bad-main", "-m", "bad reg id"],
            timestamp="1700000900 +0000",
        )
        bad_reg_res = self._assert_single_class_hit("R-9", attempt2)
        self.assertTrue(
            any("invalid registration_id" in err["message"] for err in bad_reg_res["errors"]),
            bad_reg_res["errors"],
        )
        _git(self.repo, ["tag", "-d", "eval-config-gate0--bad-main"])

        # Fail-closed when git for-each-ref for main tags cannot be inspected.
        orig_list_main = getattr(gv._GitCommitReader, "list_main_tags", None)
        if orig_list_main is not None:
            try:
                gv._GitCommitReader.list_main_tags = lambda self: None  # type: ignore[method-assign]
                self._assert_single_class_hit("R-9", attempt2)
            finally:
                gv._GitCommitReader.list_main_tags = orig_list_main  # type: ignore[method-assign]

    def test_r10_cost_metric_edge_cases(self) -> None:
        # Unknown kind
        doc = copy.deepcopy(self.template)
        doc["cost_metric"] = {"kind": "eur", "price_snapshot": None}
        self._assert_single_class_hit("R-10", doc)

        # usd with omitted price_snapshot
        doc = copy.deepcopy(self.template)
        doc["cost_metric"] = {"kind": "usd"}
        self._assert_single_class_hit("R-10", doc)

        # Non-positive unit prices
        for key in ("input_micros_per_mtok", "output_micros_per_mtok"):
            doc = copy.deepcopy(self.template)
            doc["cost_metric"]["price_snapshot"][key] = 0
            self._assert_single_class_hit("R-10", doc)

        doc = copy.deepcopy(self.template)
        doc["cost_metric"]["price_snapshot"]["other_categories"][0][
            "micros_per_mtok"
        ] = 0
        self._assert_single_class_hit("R-10", doc)

        # shadow_usd on non-loopback endpoint
        doc = copy.deepcopy(self.template)
        doc["cost_metric"] = {"kind": "shadow_usd", "price_snapshot": None}
        self._assert_single_class_hit("R-10", doc)

        # shadow_usd with non-null price_snapshot on loopback endpoint
        doc = self._make_loopback_doc()
        doc["cost_metric"] = {
            "kind": "shadow_usd",
            "price_snapshot": copy.deepcopy(
                self.template["cost_metric"]["price_snapshot"]
            ),
        }
        self._assert_single_class_hit("R-10", doc)

    def test_r11_and_r12_repository_and_pool_edge_cases(self) -> None:
        # R-11 scalar counts
        for field, bad_val in (
            ("k_main", 2),
            ("k_pilot", 1),
            ("pilot_clusters", 20),
        ):
            doc = copy.deepcopy(self.template)
            doc[field] = bad_val
            self._assert_single_class_hit("R-11", doc)

        # R-11: fewer than 2 dev_repositories (with matching 1-repo dev pool so ONLY R-11 fires)
        one_dev_pool = {
            "schema": "rsia.cluster_pool.v1",
            "pool_id": "pool-dev-one-v1",
            "kind": "dev",
            "clusters": [
                _make_cluster("dev-one-c01", "https://example.org/dev-r1.git", "1" * 40)
            ],
        }
        _write_json(self.repo / "eval" / "pools" / "pool-dev-one-v1.json", one_dev_pool)
        _git(self.repo, ["add", "."])
        _git(self.repo, ["commit", "-q", "-m", "add 1-repo dev pool"])

        doc = copy.deepcopy(self.template)
        doc["dev_repositories"] = [doc["dev_repositories"][0]]
        doc["sampler_commitment"]["dev_pool_sha256"] = gv.pool_digest(["dev-one-c01"])
        self._assert_single_class_hit("R-11", doc)

        # R-11: duplicate dev_repositories with matching 1-repo pool -> ONLY R-11
        doc_dup = copy.deepcopy(doc)
        doc_dup["dev_repositories"] = [
            self.template["dev_repositories"][0],
            self.template["dev_repositories"][0],
        ]
        self._assert_single_class_hit("R-11", doc_dup)

        # R-11: 3 holdout_repositories with matching 3-repo holdout pool -> ONLY R-11
        three_holdout = {
            "schema": "rsia.cluster_pool.v1",
            "pool_id": "pool-holdout-three-v1",
            "kind": "holdout",
            "clusters": [
                _make_cluster(
                    f"h3-r{i}-c01",
                    f"https://example.org/holdout-r{i}.git",
                    str(i + 2) * 40,
                )
                for i in (1, 2, 3)
            ],
        }
        _write_json(
            self.repo / "eval" / "pools" / "pool-holdout-three-v1.json",
            three_holdout,
        )
        _git(self.repo, ["add", "."])
        _git(self.repo, ["commit", "-q", "-m", "add 3-repo holdout pool"])

        doc_h3 = copy.deepcopy(self.template)
        doc_h3["holdout_repositories"] = doc_h3["holdout_repositories"][:3]
        doc_h3["sampler_commitment"]["holdout_pool_sha256"] = gv.pool_digest(
            ["h3-r1-c01", "h3-r2-c01", "h3-r3-c01"]
        )
        self._assert_single_class_hit("R-11", doc_h3)

        # R-11: dev/holdout repo intersection triggers R-11
        doc_overlap = copy.deepcopy(self.template)
        doc_overlap["dev_repositories"][1] = copy.deepcopy(
            doc_overlap["holdout_repositories"][0]
        )
        res_overlap = self._validate(doc_overlap)
        self.assertIn("R-11", res_overlap["rejected_classes"])

        # R-12: dev & holdout pools sharing a cluster_id -> ONLY R-12
        cid_overlap_dev = {
            "schema": "rsia.cluster_pool.v1",
            "pool_id": "pool-dev-cid-overlap",
            "kind": "dev",
            "clusters": [
                _make_cluster(
                    "holdout-r1-c01",
                    "https://example.org/dev-r1.git",
                    "1" * 40,
                    dedup_group="dg-unique-dev-1",
                ),
                _make_cluster(
                    "dev-r2-unique",
                    "https://example.org/dev-r2.git",
                    "2" * 40,
                    dedup_group="dg-unique-dev-2",
                ),
            ],
        }
        _write_json(
            self.repo / "eval" / "pools" / "pool-dev-cid-overlap.json",
            cid_overlap_dev,
        )
        # R-12: dev & holdout pools sharing a dedup_group -> ONLY R-12
        dg_overlap_dev = {
            "schema": "rsia.cluster_pool.v1",
            "pool_id": "pool-dev-dg-overlap",
            "kind": "dev",
            "clusters": [
                _make_cluster(
                    "dev-r1-dg-hit",
                    "https://example.org/dev-r1.git",
                    "1" * 40,
                    dedup_group="dg-holdout-r1-c01",
                ),
                _make_cluster(
                    "dev-r2-dg-clean",
                    "https://example.org/dev-r2.git",
                    "2" * 40,
                    dedup_group="dg-unique-dev-3",
                ),
            ],
        }
        _write_json(
            self.repo / "eval" / "pools" / "pool-dev-dg-overlap.json",
            dg_overlap_dev,
        )
        # R-12: dev pool with wrong repo_url -> ONLY R-12
        wrong_repo_dev = {
            "schema": "rsia.cluster_pool.v1",
            "pool_id": "pool-dev-wrong-repo",
            "kind": "dev",
            "clusters": [
                _make_cluster(
                    "dev-wrong-c01",
                    "https://example.org/dev-r1.git",
                    "1" * 40,
                ),
                _make_cluster(
                    "dev-wrong-c02",
                    "https://example.org/dev-unknown.git",
                    "9" * 40,
                ),
            ],
        }
        _write_json(
            self.repo / "eval" / "pools" / "pool-dev-wrong-repo.json",
            wrong_repo_dev,
        )
        _git(self.repo, ["add", "."])
        _git(self.repo, ["commit", "-q", "-m", "add R-12 overlap pools"])

        for cids in (
            ["holdout-r1-c01", "dev-r2-unique"],
            ["dev-r1-dg-hit", "dev-r2-dg-clean"],
            ["dev-wrong-c01", "dev-wrong-c02"],
        ):
            doc_r12 = copy.deepcopy(self.template)
            doc_r12["sampler_commitment"]["dev_pool_sha256"] = gv.pool_digest(cids)
            self._assert_single_class_hit("R-12", doc_r12)

    def test_r14_accepts_any_authorization_file_of_this_registration(self) -> None:
        reg = self.template["registration_id"]
        folder = self.repo / "eval" / "gate0" / reg
        first = json.loads((folder / f"budget-auth-gate0-{reg}.json").read_bytes())

        def commit(name: str, **changes) -> str:
            raw = (json.dumps(dict(first, **changes), indent=2) + "\n").encode("utf-8")
            (folder / name).write_bytes(raw)
            _git(self.repo, ["add", "."])
            _git(self.repo, ["commit", "-q", "-m", name])
            return hashlib.sha256(raw).hexdigest()

        def check(digest: str) -> dict:
            doc = copy.deepcopy(self.template)
            doc["budget_authorization_sha256"] = digest
            return self._validate(doc)

        for seq in (2, 10):
            digest = commit(f"budget-auth-gate0-{reg}-s{seq}.json", authorization_seq=seq)
            self.assertTrue(check(digest)["valid"], check(digest))
        retry = commit(f"budget-auth-gate0-{reg}-s3.json", budget_line="B-12", attempt=2)
        self.assertTrue(check(retry)["valid"], check(retry))

        refused = {
            "seq_one_suffix": commit(f"budget-auth-gate0-{reg}-s1.json", authorization_seq=1, note="a"),
            "leading_zero": commit(f"budget-auth-gate0-{reg}-s02.json", authorization_seq=2, note="b"),
            "other_name": commit(f"budget-auth-gate0-{reg}-old.json", note="c"),
            "other_registration": commit(f"budget-auth-gate0-{reg}-s4.json", registration_id="g0-other"),
            "other_line": commit(f"budget-auth-gate0-{reg}-s5.json", budget_line="B-07"),
        }
        for name, digest in refused.items():
            with self.subTest(case=name):
                self.assertEqual(check(digest)["rejected_classes"], ["R-14"])

    def test_r13_r14_r15_r16_r17_edge_cases(self) -> None:
        # R-13: input_tokens and output_tokens exceeding caps
        for key, bad_val in (("input_tokens", 3_000_001), ("output_tokens", 80_001)):
            doc = copy.deepcopy(self.template)
            doc["pilot_caps"][key] = bad_val
            self._assert_single_class_hit("R-13", doc)

        # R-14: missing budget authorization file (distinct registration_id)
        _write_host_config(self.repo, "g0-20270116-missing", _host_config_files())
        _write_probe_set(self.repo, "g0-20270116-missing", _probe_set_bytes())
        _commit_all(self.repo, "add configuration for a second id")
        doc = copy.deepcopy(self.template)
        doc["registration_id"] = "g0-20270116-missing"
        self._assert_single_class_hit("R-14", doc)

        # R-14: symlinked budget authorization file rejected
        sym_reg = "g0-20270117-symlink"
        sym_dir = self.repo / "eval" / "gate0" / sym_reg
        sym_dir.mkdir(parents=True, exist_ok=True)
        os.symlink(
            "../g0-20270115-a/budget-auth-gate0-g0-20270115-a.json",
            sym_dir / f"budget-auth-gate0-{sym_reg}.json",
        )
        _write_host_config(self.repo, sym_reg, _host_config_files())
        _write_probe_set(self.repo, sym_reg, _probe_set_bytes())
        # R-17: symlinked grader directory rejected
        os.symlink("grader", self.repo / "eval" / "grader-link")
        _git(self.repo, ["add", "."])
        _git(self.repo, ["commit", "-q", "-m", "add symlink fixtures"])

        doc_sym_auth = copy.deepcopy(self.template)
        doc_sym_auth["registration_id"] = sym_reg
        self._assert_single_class_hit("R-14", doc_sym_auth)

        # R-15: empty allowlist, loopback IP on non-loopback, non-loopback IP on loopback, bracketed IPv6, CIDR
        doc_empty_al = copy.deepcopy(self.template)
        doc_empty_al["network_allowlist"] = []
        self._assert_single_class_hit("R-15", doc_empty_al)

        for bad_ip in ("127.0.0.1", "::1", "10.0.0.1", "192.0.2.1"):
            doc = copy.deepcopy(self.template)
            doc["network_allowlist"] = ["api.example.com", bad_ip]
            self._assert_single_class_hit("R-15", doc)

        for bad_loop_entry in ("10.0.0.1", "127.0.0.2", "[::1]", "127.0.0.1/32", "0:0:0:0:0:0:0:1"):
            doc = self._make_loopback_doc(host="127.0.0.1")
            doc["network_allowlist"] = ["127.0.0.1", bad_loop_entry]
            self._assert_single_class_hit("R-15", doc)

        # R-16: wrong arm names/length
        for bad_arms in (["no_mem_matched"], ["A", "B0"]):
            doc = copy.deepcopy(self.template)
            doc["arms"] = bad_arms
            self._assert_single_class_hit("R-16", doc)

        # R-17: timeout out of range, missing dir, traversal dir, symlinked dir
        for bad_timeout in (0, 3601):
            doc = copy.deepcopy(self.template)
            doc["grader"]["timeout_secs"] = bad_timeout
            self._assert_single_class_hit("R-17", doc)

        for bad_dir in ("eval/missing", "../eval/grader", "/eval/grader", "eval/grader-link"):
            doc = copy.deepcopy(self.template)
            doc["grader"]["dir"] = bad_dir
            self._assert_single_class_hit("R-17", doc)

    def test_three_layer_priority_and_layer3_aggregation(self) -> None:
        # Layer 1 (R-1) short-circuits Layer 2 (R-3) and Layer 3 (R-2, R-16)
        doc_l1 = copy.deepcopy(self.template)
        doc_l1["extra_unknown"] = True
        doc_l1["exec_profile"]["max_output_tokens"] = 0
        doc_l1["profile"] = "noninferior_savings"
        doc_l1["arms"] = ["wrong"]
        self._assert_single_class_hit("R-1", doc_l1)

        # Layer 2 (R-3) short-circuits Layer 3 (R-2, R-16)
        doc_l2 = copy.deepcopy(self.template)
        doc_l2["exec_profile"]["harness"]["version_exact"] = "latest"
        doc_l2["profile"] = "noninferior_savings"
        doc_l2["arms"] = ["wrong"]
        self._assert_single_class_hit("R-3", doc_l2)

        # Layer 3 reports ALL triggered classes in canonical numeric order
        doc_l3 = copy.deepcopy(self.template)
        doc_l3["profile"] = "noninferior_savings"
        doc_l3["pilot_caps"]["output_tokens"] = 80_001
        doc_l3["arms"] = ["mem_min", "no_mem_matched"]
        res = self._validate(doc_l3)
        self.assertFalse(res["valid"])
        self.assertEqual(res["rejected_classes"], ["R-2", "R-13", "R-16"])

    def test_jcs_and_pool_digest_determinism(self) -> None:
        # RFC 8785 §3.2.2.3 float normalization
        self.assertEqual(gv.jcs_dumps(-0.0), "0")
        self.assertEqual(gv.jcs_dumps(1.0), "1")
        self.assertEqual(gv.jcs_dumps(1e20), "100000000000000000000")
        self.assertEqual(gv.jcs_dumps(1e21), "1e+21")
        self.assertEqual(gv.jcs_dumps(1e-6), "0.000001")
        self.assertEqual(gv.jcs_dumps(1e-7), "1e-7")

        # RFC 8785 §3.2.3 UTF-16-BE key ordering: U+1F600 (0xD83D 0xDE00) < U+E000 (0xE000)
        obj_jcs = gv.jcs_dumps({"\ue000": 1, "\U0001f600": 2})
        self.assertEqual(obj_jcs, '{"\U0001f600":2,"\ue000":1}')

        # Pool digest sorts array by UTF-8 bytes: U+E000 (0xEE ...) < U+1F600 (0xF0 ...)
        expected_pool_sha = hashlib.sha256(
            '["\ue000","\U0001f600"]'.encode("utf-8")
        ).hexdigest()
        self.assertEqual(
            gv.pool_digest(["\U0001f600", "\ue000"]), expected_pool_sha
        )
        # Empty exposure set digest matches SHA-256(b"[]")
        self.assertEqual(
            gv.pool_digest([]),
            "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945",
        )

    def test_missing_file_and_invalid_commit_fail_closed(self) -> None:
        missing = Path(self._tmp.name) / "does_not_exist.json"
        rc, cli_res = _run_cli(missing, self.repo)
        self.assertNotEqual(rc, 0)
        self.assertFalse(cli_res["valid"])
        self.assertEqual(cli_res["rejected_classes"], ["R-1"])

        rc_bad_commit, bad_res = _run_cli(
            TEMPLATE_PATH, self.repo, commit="nonexistent-ref-xyz"
        )
        self.assertNotEqual(rc_bad_commit, 0)
        self.assertFalse(bad_res["valid"])
        self.assertEqual(
            bad_res["rejected_classes"], ["R-12", "R-14", "R-17", "R-18", "R-20"]
        )


if __name__ == "__main__":
    unittest.main()
