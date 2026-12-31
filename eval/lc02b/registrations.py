"""Offline full-size synthetic registration validation harness (plan2:LC-02b).

Exercises the real Gate 0 registration validator (`eval/gate0/rsia-gate0-validate.py`)
and funnel registration validator (`scripts/validate_funnel_registration.py`) against
self-contained temporary Git fixtures with zero paid calls and test-only seeds:
  - Gate 0 placeholder-free template passes; all 20 classes R-1..R-20 trigger strictly
    as single-class hits;
  - All 4 funnel registration templates (A-2 L1, A-2 L2, A-3 L1, A-3 L2) pass; all 14
    classes FR-1..FR-14 trigger cleanly;
  - FR-13 rejects K=0 on L1 (forbidding k0_first bypass) and over-budget 4-arm A-2 L2
    and 5-arm A-3 L2 authorizations;
  - L1 and L2 recompute c_cap_usd_micros from their own price_snapshot while taking
    only cap_in and cap_out from Gate 0 caps.json (plan2:D-55, plan2:D-79).

Python 3.12 standard library only.
"""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
TEMPLATE_PATH = REPO_ROOT / "eval" / "gate0" / "schema" / "template.registration.json"
HOST_CONFIG_PATHS_REL = "governance/host-config-paths.txt"
HEX = "ab" * 32
DECISION_ID = "g0-lc02b-syn"
MAIN_TAG = f"eval-config-gate0-{DECISION_ID}-main"
EVAL_ROOT = "/var/tmp/rsia-lc02b-eval-root"
L0_CASES = {
    "A-2": ("A2-02", "A1-07", "A1-06", "A2-01", "A2-18"),
    "A-3": ("A2-02", "A1-07", "A1-06", "A2-01", "A2-18", "A3-05"),
}
PHASE_LEVELS = (("A-2", "L1"), ("A-2", "L2"), ("A-3", "L1"), ("A-3", "L2"))
TEMPLATE_GRADER_PY = (
    '#!/usr/bin/env python3\n'
    '"""Deterministic Gate 0 template grader fixture."""\n'
    "\n\n"
    "def grade() -> int:\n"
    "    return 0\n"
)
FUNNEL_GRADER_BYTES = b"Synthetic grader directory of the offline LC-02b fixture.\n"
FUNNEL_HOOKS = {
    "hooks.json": b'{"hooks": []}\n',
    "mcp.json": b'{"mcpServers": {}}\n',
}


def _load_module(name: str, path: Path) -> Any:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


gate0 = _load_module("rsia_gate0_validate", REPO_ROOT / "eval" / "gate0" / "rsia-gate0-validate.py")
funnel = _load_module("rsia_funnel_validate", REPO_ROOT / "scripts" / "validate_funnel_registration.py")
sampler = _load_module("rsia_sampler_sha256_rank", REPO_ROOT / "scripts" / "sampler_sha256_rank.py")


class SyntheticRegistrationsError(ValueError):
    """Raised when an offline synthetic LC-02b registration check fails."""


def _git_env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_AUTHOR_NAME": "fixture",
        "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": "1736899200 +0000",
        "GIT_COMMITTER_NAME": "fixture",
        "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_DATE": "1736899200 +0000",
        "GIT_TERMINAL_PROMPT": "0",
    }


def _git(repo: Path, args: list[str]) -> str:
    res = subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "core.hooksPath=" + os.devnull,
            "-c",
            "core.fsmonitor=false",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "tag.gpgsign=false",
            "-c",
            "core.autocrlf=false",
            *args,
        ],
        env=_git_env(),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        check=False,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr.decode('utf-8', errors='replace')}")
    return res.stdout.decode("utf-8", errors="replace").strip()


def _encode(val: Any) -> bytes:
    return val if isinstance(val, bytes) else (json.dumps(val, indent=2) + "\n").encode("utf-8")


def _sha(val: Any) -> str:
    return hashlib.sha256(_encode(val)).hexdigest()


def _git_tree_sha(name: str, data: bytes) -> str:
    blob = hashlib.sha1(b"blob %d\0" % len(data) + data).digest()
    entry = b"100644 " + name.encode("utf-8") + b"\0" + blob
    return hashlib.sha1(b"tree %d\0" % len(entry) + entry).hexdigest()


# ---------------------------------------------------------------------------
# Gate 0 R-1..R-20 synthetic fixture & sweep
# ---------------------------------------------------------------------------


def _build_gate0_companion_repo(repo_dir: Path) -> dict[str, Any]:
    template_doc = gate0.loads_strict_json(TEMPLATE_PATH.read_bytes())
    _git(repo_dir, ["init", "-q"])

    grader_file = repo_dir / "eval" / "grader" / "grade.py"
    grader_file.parent.mkdir(parents=True, exist_ok=True)
    grader_file.write_text(TEMPLATE_GRADER_PY, encoding="utf-8")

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

    def _mk_cluster(cid: str, repo_url: str, commit: str, tpl: str) -> dict[str, Any]:
        return {
            "cluster_id": cid,
            "repo_url": repo_url,
            "base_commit": commit,
            "parent_template": tpl,
            "source": "public_repo_fixture",
            "exposure_status": "public_pretraining_unverified",
            "content_sha256": hashlib.sha256(f"{cid}:content".encode("utf-8")).hexdigest(),
            "dedup_group": f"dg-{cid}",
            "subtasks": [f"{cid}-s1", f"{cid}-s2", f"{cid}-s3"],
        }

    dev_pool = {
        "schema": "rsia.cluster_pool.v1",
        "pool_id": "pool-dev-template-v1",
        "kind": "dev",
        "clusters": [
            _mk_cluster(f"dev-r{ri}-c{ci:02d}", url, sha_c, "template-dev-v1")
            for ri, (url, sha_c) in enumerate(dev_repos, 1)
            for ci in range(1, 14)
        ],
    }
    holdout_pool = {
        "schema": "rsia.cluster_pool.v1",
        "pool_id": "pool-holdout-template-v1",
        "kind": "holdout",
        "clusters": [
            _mk_cluster(f"holdout-r{ri}-c{ci:02d}", url, sha_c, "template-holdout-v1")
            for ri, (url, sha_c) in enumerate(holdout_repos, 1)
            for ci in range(1, 21)
        ],
    }
    for rel, obj in (
        ("eval/pools/pool-dev-template-v1.json", dev_pool),
        ("eval/pools/pool-holdout-template-v1.json", holdout_pool),
    ):
        p = repo_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(_encode(obj))

    reg_id = template_doc["registration_id"]
    auth_doc = {
        "schema": "rsia.budget_authorization.v1",
        "budget_line": "B-01",
        "registration_id": reg_id,
        "attempt": 1,
        "limit_usd_micros": 720_000_000,
        "parts": [
            {"part": "smoke", "limit_usd_micros": 15_000_000},
            {"part": "pilot", "limit_usd_micros": 120_000_000},
            {"part": "canary", "limit_usd_micros": 6_720_000},
            {"part": "main", "limit_usd_micros": 578_280_000},
        ],
        "exec_profile_sha256": gate0.jcs_sha256(template_doc["exec_profile"]),
        "price_snapshot_sha256": "2" * 64,
        "billing_scope": None,
        "authorized_at_utc": "2027-01-15T00:00:00Z",
        "approval_presence": "unenforced",
    }
    auth_path = repo_dir / "eval" / "gate0" / reg_id / f"budget-auth-gate0-{reg_id}.json"
    auth_path.parent.mkdir(parents=True, exist_ok=True)
    auth_path.write_bytes(_encode(auth_doc))

    host_entries = (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_text(encoding="utf-8").split()
    hc_dir = repo_dir / "eval" / "runner" / "host-config" / reg_id
    hc_dir.mkdir(parents=True, exist_ok=True)
    (hc_dir / "hooks.json").write_bytes(b'{"hooks":{}}\n')
    (hc_dir / "mcp.json").write_bytes(b'{"mcpServers":{}}\n')
    (hc_dir / "moved-paths.json").write_bytes((json.dumps(host_entries) + "\n").encode("utf-8"))

    listed = repo_dir / HOST_CONFIG_PATHS_REL
    listed.parent.mkdir(parents=True, exist_ok=True)
    listed.write_bytes((REPO_ROOT / HOST_CONFIG_PATHS_REL).read_bytes())

    probes = [
        {
            "probe_id": f"p{i:02d}",
            "body": json.dumps(
                {"max_tokens": 2000, "messages": [{"role": "user", "content": f"synthetic question {i}"}]}
            ),
            "answer": str(i),
        }
        for i in range(20)
    ]
    probe_path = repo_dir / "eval" / "gate0" / reg_id / "canary-probes.json"
    probe_path.write_bytes(_encode({"schema": "rsia.canary_probe_set.v1", "probes": probes}))

    _git(repo_dir, ["add", "-A", "-f"])
    _git(repo_dir, ["commit", "-q", "-m", "gate0 baseline"])
    return template_doc


def _assert_gate0_single_class(
    expected_cls: str,
    payload: bytes | dict[str, Any],
    repo_root: Path,
) -> None:
    raw = payload if isinstance(payload, bytes) else _encode(payload)
    res = gate0.validate_registration_bytes(raw, repo_root=repo_root, commit="HEAD")
    classes = sorted({e["class"] for e in res["errors"]})
    if res["valid"] or classes != [expected_cls]:
        raise SyntheticRegistrationsError(
            f"Gate 0 expected single-class hit [{expected_cls}], got valid={res['valid']} classes={classes!r}"
        )


def verify_gate0_r1_to_r20() -> dict[str, Any]:
    """Verify Gate 0 template passes and every rejection class R-1..R-20 hits strictly alone."""
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "gate0-repo"
        repo.mkdir()
        tpl = _build_gate0_companion_repo(repo)
        ok_res = gate0.validate_registration_bytes(_encode(tpl), repo_root=repo, commit="HEAD")
        if not ok_res["valid"] or ok_res["errors"]:
            raise SyntheticRegistrationsError(f"Gate 0 template failed validation: {ok_res['errors']!r}")

        def _mut() -> dict[str, Any]:
            return copy.deepcopy(tpl)

        cases: list[tuple[str, bytes | dict[str, Any]]] = []
        # R-1
        cases.append(("R-1", b'{"schema":"rsia.gate0_registration.v1","schema":"rsia.gate0_registration.v1"}'))
        # R-2
        d = _mut(); d["profile"] = "noninferior_savings"; cases.append(("R-2", d))
        # R-3
        d = _mut(); d["exec_profile"]["harness"]["version_exact"] = "latest"; cases.append(("R-3", d))
        # R-4
        d = _mut(); d["exec_profile"]["credential_kind"] = "oauth_session"; cases.append(("R-4", d))
        # R-5
        d = _mut(); d["terms_snapshot"][1]["source_grade"] = "second_hand"; cases.append(("R-5", d))
        # R-6
        d = _mut(); d["exec_profile"]["host_class"] = "codex"; d["decision_config"]["host_class"] = "codex"; cases.append(("R-6", d))
        # R-7
        d = _mut(); d["exec_profile"]["endpoint"] = "http://api.example.com/v1/messages"; cases.append(("R-7", d))
        # R-8
        d = _mut(); d["decision_config"]["model_version_string"] = "other-model-2027"; cases.append(("R-8", d))
        # R-9
        d = _mut(); d["attempt_index"] = 3; d["exploratory"] = False; cases.append(("R-9", d))
        # R-10
        d = _mut(); d["cost_metric"] = {"kind": "usd", "price_snapshot": None}; cases.append(("R-10", d))
        # R-11
        d = _mut(); d["n"] = 40; cases.append(("R-11", d))
        # R-12
        d = _mut(); d["sampler_commitment"]["dev_pool_sha256"] = "0" * 64; cases.append(("R-12", d))
        # R-13
        d = _mut(); d["pilot_caps"]["spend_usd_micros"] = 120_000_001; cases.append(("R-13", d))
        # R-14
        d = _mut(); d["budget_authorization_sha256"] = "f" * 64; cases.append(("R-14", d))
        # R-15
        d = _mut(); d["network_allowlist"] = ["api.example.com", "*.example.com"]; cases.append(("R-15", d))
        # R-16
        d = _mut(); d["arms"] = ["mem_min", "no_mem_matched"]; cases.append(("R-16", d))
        # R-17
        d = _mut(); d["grader"]["tree_sha"] = "0" * 40; cases.append(("R-17", d))
        # R-18
        d = _mut(); d["exec_profile"]["harness"]["hook_config_sha256"] = "0" * 64; cases.append(("R-18", d))
        # R-19
        d = _mut()
        d["cost_metric"]["price_snapshot"]["other_categories"] = [
            c for c in d["cost_metric"]["price_snapshot"]["other_categories"] if c["category"] != "cache_read"
        ]
        cases.append(("R-19", d))
        # R-20
        d = _mut(); d["canary"]["probe_set_sha256"] = "0" * 64; cases.append(("R-20", d))

        verified: list[str] = []
        for cls_name, payload in cases:
            _assert_gate0_single_class(cls_name, payload, repo)
            verified.append(cls_name)

        return {
            "ok": True,
            "template_valid": True,
            "classes_verified": verified,
        }


# ---------------------------------------------------------------------------
# Funnel FR-1..FR-14, FR-13 budget boundaries, and BC3 C_cap recomputation
# ---------------------------------------------------------------------------


def _rid_of(phase: str, level: str) -> str:
    return f"{phase.replace('-', '').lower()}-{level.lower()}-syn"


def _make_policy_bytes(k1_milli: int) -> bytes:
    return gate0.jcs_bytes(
        {
            "schema": "rsia.memory_policy.v1",
            "bm25plus": {"k1_milli": k1_milli, "b_milli": 750, "delta_milli": 1000},
            "max_delivered": 5,
            "max_context_bytes": 4096,
        }
    )


class _FunnelFixture:
    """Self-contained synthetic repository holding all four funnel registrations."""

    def __init__(self, root: Path, *, level: str = "L2", phase: str = "A-2") -> None:
        self.root = root
        self.level = level
        self.phase = phase
        self.template = json.loads(TEMPLATE_PATH.read_text(encoding="utf-8"))
        self.host_class = self.template["exec_profile"]["host_class"]
        self.model = self.template["exec_profile"]["model_version_string"]
        self.initial_policy = _make_policy_bytes(1200)
        self.chosen_policy = _make_policy_bytes(1300)
        self.files: dict[str, Any] = {}
        self.tasks: dict[str, list[dict[str, str]]] = {}

        self.dev = self._make_pool("pool-dev", "dev", 5, 8)
        self.holdout = self._make_pool("pool-holdout", "holdout", 4, 20)
        self.exposed = ["holdout-r1-c01"]
        self.gate0_exposed = [f"dev-r{r}-c{c:02d}" for r in range(1, 6) for c in range(1, 6)]
        self.all_seeds = {
            ("A-2", "L1"): {"sampler_seed": "910001", "signflip_seed": "910002"},
            ("A-2", "L2"): {"sampler_seed": "920001", "signflip_seed": "920002"},
            ("A-3", "L1"): {"sampler_seed": "930001", "signflip_seed": "930002"},
            ("A-3", "L2"): {"sampler_seed": "940001", "signflip_seed": "940002"},
        }
        self._add_decision_run()
        self._add_host_config()
        self._add_l1_outputs()
        self.docs = {key: self._make_registration(*key) for key in PHASE_LEVELS}
        self.doc = self.docs[phase, level]
        for doc in self.docs.values():
            self.add_authorization(doc)
        self.commit_to_pools()

    def _repos(self, kind: str, count: int) -> list[dict[str, str]]:
        return [
            {"repo_url": f"https://example.org/{kind}-r{i}.git", "base_commit": f"{i:040x}"}
            for i in range(1, count + 1)
        ]

    def _make_pool(self, pool_id: str, kind: str, repo_count: int, per_repo: int) -> dict[str, Any]:
        rows = self._repos(kind, repo_count)
        clusters = []
        for r_idx, repo in enumerate(rows, 1):
            for c_idx in range(1, per_repo + 1):
                cid = f"{kind}-r{r_idx}-c{c_idx:02d}"
                tasks = [
                    {
                        "subtask_id": s,
                        **{
                            f"{name}_sha256": hashlib.sha256(f"{name} {cid} {s}".encode("utf-8")).hexdigest()
                            for name in ("prompt", "solution", "hidden_tests")
                        },
                    }
                    for s in ("s1", "s2", "s3")
                ]
                self.tasks[cid] = tasks
                clusters.append(
                    {
                        "cluster_id": cid,
                        **repo,
                        "parent_template": "t",
                        "source": "written",
                        "exposure_status": "public_pretraining_unverified",
                        "content_sha256": gate0.jcs_sha256(tasks),
                        "dedup_group": cid,
                        "subtasks": ["s1", "s2", "s3"],
                    }
                )
        return {"schema": "rsia.cluster_pool.v1", "pool_id": pool_id, "kind": kind, "clusters": clusters}

    def _digest_file(self, pool_doc: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": "rsia.cluster_pool_digest.v1",
            "pool_id": pool_doc["pool_id"],
            "pool_sha256": sampler.pool_digest([c["cluster_id"] for c in pool_doc["clusters"]]),
            "tasks": [
                {"cluster_id": c["cluster_id"], **task}
                for c in pool_doc["clusters"]
                for task in self.tasks[c["cluster_id"]]
            ],
        }

    def _add_decision_run(self) -> None:
        usage = {
            "input": 40_000,
            "output": 20_000,
            "cache_write_5m": 0,
            "cache_write_1h": 0,
            "cache_read": 1_160_000,
        }
        self.pilot = [
            {
                "part": "pilot",
                "arm": arm,
                "cluster_id": cid,
                "run_index": run_i,
                "invalid_reason": "",
                "truncation_reason": "none",
                "usage_by_category": dict(usage),
            }
            for cid in self.gate0_exposed
            for arm in ("no_mem_matched", "mem_min")
            for run_i in (0, 1)
        ]
        self.files[f"eval/gate0/{DECISION_ID}/registration.json"] = {
            "registration_id": DECISION_ID,
            "decision_config": {"host_class": self.host_class, "model_version_string": self.model},
        }
        self.gate0_c_cap = funnel.c_cap_usd_micros(self.pilot, funnel.usage_prices(self.template))
        self.files[f"reports/gate0/{DECISION_ID}/caps.json"] = {
            "schema": "rsia.gate0_caps.v1",
            "registration_id": DECISION_ID,
            "cap_in": 1_730_000,
            "cap_out": 30_000,
            "c_cap_usd_micros": self.gate0_c_cap,
            "pilot_outcomes_sha256": HEX,
        }

    def _add_host_config(self) -> None:
        listed = (REPO_ROOT / HOST_CONFIG_PATHS_REL).read_text(encoding="utf-8")
        self.files[HOST_CONFIG_PATHS_REL] = listed.encode("utf-8")
        moved = [line.strip() for line in listed.splitlines() if line.strip() and not line.startswith("#")]
        self.host_config = {**FUNNEL_HOOKS, "moved-paths.json": _encode(moved)}
        for key in PHASE_LEVELS:
            rid = _rid_of(*key)
            for name, data in self.host_config.items():
                self.files[f"eval/runner/host-config/{rid}/{name}"] = data
        self.files["eval/grader/README"] = FUNNEL_GRADER_BYTES

    def _add_l1_outputs(self) -> None:
        for phase, chosen in (("A-2", "c2"), ("A-3", "k1")):
            l1 = _rid_of(phase, "L1")
            self.files[f"reports/experiments/{l1}/selection.json"] = {
                "selected_candidate_id": chosen,
                "rule": "max_score",
                "scores": [],
                "not_run": [],
            }
        self.files[f"eval/exposure/{_rid_of('A-2', 'L1')}.json"] = [{"cluster_id": c} for c in self.exposed]
        self.files[f"eval/exposure/{_rid_of('A-3', 'L1')}.json"] = [{"cluster_id": "dev-r1-c01"}]
        for phase in ("A-2", "A-3"):
            self.files[f"eval/exposure/{_rid_of(phase, 'L2')}.json"] = []

    def _probe_bytes(self) -> bytes:
        body = json.dumps(
            {"model": self.model, "max_tokens": 2000, "messages": [{"role": "user", "content": "1+1"}]}
        )
        probes = [{"probe_id": f"p{i}", "body": body, "answer": "2"} for i in range(20)]
        return json.dumps({"schema": "rsia.canary_probe_set.v1", "probes": probes}).encode("utf-8")

    def _arms(self, phase: str, level: str, init_dig: str, chosen_dig: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]] | None]:
        def arm(name: str, origin: str = "zero_skill", bundle: str = HEX, mem: str | None = None, dig: str = HEX) -> dict[str, Any]:
            return {
                "arm": name,
                "origin": origin,
                "bundle_digest": bundle,
                "memory_policy_digest": mem,
                "eval_arm_sha256": dig,
            }

        def cand(cid: str, origin: str, bundle: str, mem: str | None) -> dict[str, Any]:
            return {
                "candidate_id": cid,
                "origin": origin,
                "bundle_digest": bundle,
                "memory_policy_digest": mem,
                "eval_arm_sha256": "ba" * 32,
            }

        if level == "L1" and phase == "A-2":
            return [arm("A")], [cand("c1", "zero_skill", HEX, init_dig), cand("c2", "zero_skill", HEX, chosen_dig)]
        if level == "L1":
            return [arm("A")], [cand("k1", "candidate", "cd" * 32, None), cand("k2", "candidate", "ce" * 32, None)]
        if phase == "A-2":
            return [
                arm("A"),
                arm("B0", mem=chosen_dig, dig="b0" * 32),
                arm("B0x", mem=chosen_dig, dig="b1" * 32),
                arm("Mem-Min"),
            ], None
        return [
            arm("A"),
            arm("B0", mem=chosen_dig, dig="b0" * 32),
            arm("B1", "static_harness", "be" * 32, None, "b2" * 32),
            arm("C", "candidate", "cd" * 32, None, "b3" * 32),
            arm("B0+C", "candidate", "cd" * 32, chosen_dig, "b4" * 32),
        ], None

    def _make_registration(self, phase: str, level: str) -> dict[str, Any]:
        rid = _rid_of(phase, level)
        l2 = level == "L2"
        l0 = []
        for seq, case in enumerate(L0_CASES[phase], 1):
            path = f"reports/acceptance/{case}/20270530-{'1' * 12}-linux-x86_64-{seq:04d}.json"
            rec = {
                "id": case,
                "commit_sha": "1" * 40,
                "platform": "linux-x86_64",
                "seq": seq,
                "executed_at_utc": "2027-05-30T00:00:00Z",
                "result": "pass",
                "measurements": {},
                "evidence": [],
            }
            self.files[path] = rec
            l0.append({"file": path, "sha256": _sha(rec)})

        probes = self._probe_bytes()
        if l2:
            self.files[f"eval/registrations/{rid}.canary-probes.json"] = probes

        profile = copy.deepcopy(self.template["exec_profile"])
        profile["harness"]["hook_config_sha256"] = gate0.host_config_digest(self.host_config)
        policies = {hashlib.sha256(p).hexdigest(): p for p in (self.initial_policy, self.chosen_policy)}
        init_dig, chosen_dig = list(policies.keys())
        arms, candidates = self._arms(phase, level, init_dig, chosen_dig)
        for entry in [*arms, *(candidates or ())]:
            dig = entry["memory_policy_digest"]
            if dig:
                self.files[f"eval/registrations/{rid}.policies/{dig}.json"] = policies[dig]

        static = None
        if phase == "A-3":
            h_path = f"eval/static-harness/{_rid_of('A-3', 'L1')}.skill.md"
            self.files[h_path] = b"Run the project tests before finishing.\n"
            static = {
                "file": h_path,
                "sha256": _sha(self.files[h_path]),
                "author": "author-a",
                "reviewer": "reviewer-b",
                "author_minutes": 60,
                "review_minutes": 30,
                "review_level": "independent",
            }
        selection = None
        if l2:
            l1 = _rid_of(phase, "L1")
            selection = {
                "l1_registration_id": l1,
                "selection_sha256": _sha(self.files[f"reports/experiments/{l1}/selection.json"]),
            }
        hyps = {
            "A-2": ["B0>A", "B0>B0x"],
            "A-3": ["B0+C>A", "B0+C>B0", "B0+C>C", "B0+C>B1", "C>A", "C>B1"],
        }
        return {
            "schema": "rsia.funnel_registration.v1",
            "registration_id": rid,
            "phase": phase,
            "level": level,
            "descriptive": True,
            "unit": "cluster",
            "engine_commit": "1" * 40,
            "l0_records": l0,
            "decision_registration_id": DECISION_ID,
            "exec_profile": profile,
            "cost_metric": copy.deepcopy(self.template["cost_metric"]),
            "terms_snapshot": copy.deepcopy(self.template["terms_snapshot"]),
            "caps": {"cap_in": 1_730_000, "cap_out": 30_000, "c_cap_usd_micros": self.gate0_c_cap},
            "dev_repositories": self._repos("dev", 5),
            "holdout_repositories": self._repos("holdout", 4),
            "pools": {"dev_pool_id": "pool-dev", "holdout_pool_id": "pool-holdout"},
            "sampler_commitment": {"algorithm": "rsia.sampler.sha256_rank.v1", "pool_sha256": "", "seed_sha256": ""},
            "n": 75 if l2 else 30,
            "k": 3 if l2 else 2,
            "clusters": [],
            "clusters_sha256": "",
            "exposure_set_sha256": "",
            "selection": selection,
            "baseline": {"kind": "zero_skill", "profile_id": "default", "bundle_digest": HEX, "audit_genesis_digest": HEX},
            "static_harness": static,
            "arms": arms,
            "candidates": candidates,
            "control_arm": None if l2 else "A",
            "hypotheses": hyps[phase] if l2 else None,
            "alpha": 0.05 if l2 else None,
            "stopping": "fixed_sample",
            "canary": {"probe_set_sha256": hashlib.sha256(probes).hexdigest(), "probes": 20, "k": 3, "checkpoints": 4} if l2 else None,
            "signflip_seed_sha256": "",
            "grader": {"dir": "eval/grader", "tree_sha": _git_tree_sha("README", FUNNEL_GRADER_BYTES), "timeout_secs": 600},
            "budget_authorization_sha256": "",
            "network_allowlist": list(self.template["network_allowlist"]),
            "credential_injection": "egress_proxy",
            "eval_root": EVAL_ROOT,
            "deletion_due_days": 7,
        }

    def add_authorization(self, doc: dict[str, Any], **changes: Any) -> None:
        vba = funnel.budget
        line = funnel.BUDGET_LINES[doc["phase"], doc["level"]]
        snap = doc["cost_metric"]["price_snapshot"]
        limit = 1_080_000_000 if doc["level"] == "L2" else 200_000_000
        canary = vba.compute_canary_limit_usd_micros(snap["input_micros_per_mtok"], snap["output_micros_per_mtok"])
        parts = (
            [{"part": "canary", "limit_usd_micros": canary}, {"part": "arms", "limit_usd_micros": limit - canary}]
            if doc["level"] == "L2"
            else []
        )
        content = {
            "schema": vba.SCHEMA_VERSION,
            "budget_line": line,
            "registration_id": doc["registration_id"],
            "attempt": None,
            "limit_usd_micros": limit,
            "parts": parts,
            "exec_profile_sha256": gate0.jcs_sha256(doc["exec_profile"]),
            "price_snapshot_sha256": vba.price_snapshot_digest(snap),
            "billing_scope": None,
            "authorized_at_utc": "2027-06-01T00:00:00Z",
            "approval_presence": "unenforced",
            "authorization_seq": 1,
            "supersedes_authorization_sha256": None,
            "prior_settled_usd_micros": 0,
            "prior_open_reserve_usd_micros": 0,
            **changes,
        }
        self.files[vba.canonical_relative_path(line)] = content
        doc["budget_authorization_sha256"] = _sha(content)

    def commit_to_pools(self) -> None:
        exposed = sorted(set(self.exposed + self.gate0_exposed + ["dev-r1-c01"]))
        for key, doc in self.docs.items():
            l2 = key[1] == "L2"
            seeds = self.all_seeds[key]
            source = self.holdout if l2 else self.dev
            by_repo: dict[str, list[str]] = {}
            for cluster in source["clusters"]:
                by_repo.setdefault(cluster["repo_url"], []).append(cluster["cluster_id"])
            drawn = sampler.draw_stratified(
                by_repo,
                seeds["sampler_seed"],
                "l2" if l2 else "l1",
                75 if l2 else 30,
                exposed_ids=exposed if l2 else None,
            )
            doc["clusters"] = drawn["clusters"]
            doc["clusters_sha256"] = drawn["clusters_sha256"]
            doc["exposure_set_sha256"] = sampler.pool_digest(exposed)
            doc["sampler_commitment"]["pool_sha256"] = sampler.pool_digest(
                [c["cluster_id"] for c in source["clusters"]]
            )
            doc["sampler_commitment"]["seed_sha256"] = sampler.seed_digest(seeds["sampler_seed"])
            doc["signflip_seed_sha256"] = sampler.seed_digest(seeds["signflip_seed"])

    def write_and_validate(self, *, doc_override: dict[str, Any] | None = None, raw_override: bytes | None = None) -> dict[str, Any]:
        files = dict(self.files)
        for name, pool_doc in (("pool-dev", self.dev), ("pool-holdout", self.holdout)):
            files[f"eval/pools/{name}.json"] = pool_doc
            files[f"eval/pools/{name}.digest.json"] = self._digest_file(pool_doc)
        for key, doc in self.docs.items():
            rid = _rid_of(*key)
            files[f"eval/registrations/{rid}.seeds.json"] = self.all_seeds[key]
            files[f"eval/registrations/{rid}.authorization.json"] = {
                "registration_sha256": gate0.jcs_sha256(doc)
            }
            files[f"eval/registrations/{rid}.json"] = doc
        files[f"reports/gate0/{DECISION_ID}/outcomes.jsonl"] = "".join(
            json.dumps(r) + "\n" for r in self.pilot
        ).encode("utf-8")

        for rel, val in files.items():
            path = self.root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(_encode(val))
        if not (self.root / ".git").exists():
            _git(self.root, ["init", "-q"])
        _git(self.root, ["add", "-A", "-f"])
        _git(self.root, ["commit", "-q", "--allow-empty", "-m", "funnel fixture"])
        _git(self.root, ["tag", "-f", MAIN_TAG])

        target_raw = raw_override if raw_override is not None else _encode(doc_override or self.doc)
        return funnel.validate_registration_bytes(target_raw, repo_root=self.root, commit="HEAD")


def verify_funnel_fr1_to_fr14() -> dict[str, Any]:
    """Verify all 4 funnel templates pass and every class FR-1..FR-14 triggers cleanly."""
    valid_templates: list[str] = []
    with tempfile.TemporaryDirectory() as td:
        base_repo = Path(td) / "valid-all4"
        base_repo.mkdir()
        fx0 = _FunnelFixture(base_repo, level="L2", phase="A-2")
        for phase, level in PHASE_LEVELS:
            res = fx0.write_and_validate(doc_override=fx0.docs[phase, level])
            if not res["valid"] or res["errors"]:
                raise SyntheticRegistrationsError(f"Funnel template {phase}:{level} failed: {res['errors']!r}")
            valid_templates.append(f"{phase}:{level}")

        verified: list[str] = []

        def _check_single(expected_cls: str, *, level: str = "L2", phase: str = "A-2", edit_fn: Any = None, raw: bytes | None = None) -> None:
            sub = Path(td) / f"case-{expected_cls.lower()}"
            sub.mkdir()
            fx = _FunnelFixture(sub, level=level, phase=phase)
            if edit_fn is not None:
                edit_fn(fx)
            res = fx.write_and_validate(raw_override=raw)
            classes = sorted({e["class"] for e in res["errors"]})
            if res["valid"] or classes != [expected_cls]:
                raise SyntheticRegistrationsError(
                    f"Funnel expected single-class hit [{expected_cls}], got valid={res['valid']} classes={classes!r}"
                )
            verified.append(expected_cls)

        _check_single("FR-1", raw=b'{"level":"L1","level":"L2"}')
        _check_single("FR-2", edit_fn=lambda fx: fx.doc.__setitem__("descriptive", False))
        _check_single("FR-3", level="L1", edit_fn=lambda fx: fx.doc["exec_profile"].__setitem__("effort", ""))
        _check_single("FR-4", edit_fn=lambda fx: fx.doc["exec_profile"].__setitem__("model_version_string", "other-model-x"))
        _check_single("FR-5", edit_fn=lambda fx: fx.doc["caps"].__setitem__("c_cap_usd_micros", 700_000))
        _check_single("FR-6", edit_fn=lambda fx: fx.doc["sampler_commitment"].__setitem__("seed_sha256", HEX))
        _check_single("FR-7", edit_fn=lambda fx: fx.doc["exposure_set_sha256"] and fx.doc.__setitem__("exposure_set_sha256", HEX))
        _check_single("FR-8", edit_fn=lambda fx: fx.doc["arms"].append({**fx.doc["arms"][0], "arm": "D"}))
        _check_single("FR-9", edit_fn=lambda fx: fx.doc.__setitem__("alpha", 0.1))
        _check_single("FR-10", edit_fn=lambda fx: fx.doc["canary"].__setitem__("probes", 19))
        _check_single("FR-11", edit_fn=lambda fx: fx.doc["l0_records"].pop())
        _check_single("FR-12", edit_fn=lambda fx: fx.doc.__setitem__("budget_authorization_sha256", HEX))
        _check_single("FR-13", level="L1", edit_fn=lambda fx: fx.add_authorization(fx.doc, limit_usd_micros=71_999_999))
        _check_single("FR-14", edit_fn=lambda fx: fx.doc["baseline"].__setitem__("kind", "invalid_kind"))

        return {
            "ok": True,
            "valid_templates": valid_templates,
            "classes_verified": verified,
        }


def verify_fr13_budget_boundaries() -> dict[str, Any]:
    """Verify FR-13 K=0 L1 rejection and 4-arm A-2 / 5-arm A-3 L2 budget boundaries."""
    with tempfile.TemporaryDirectory() as td:
        # 1) L1 K=1 exact (120 * c_cap = 72_000_000) passes; K=0 (71_999_999) rejected with FR-13.
        fx_l1_ok = _FunnelFixture(Path(td) / "l1-ok", level="L1", phase="A-2")
        c_cap = fx_l1_ok.gate0_c_cap
        fx_l1_ok.add_authorization(fx_l1_ok.doc, limit_usd_micros=120 * c_cap)
        r_l1_ok = fx_l1_ok.write_and_validate()
        if not r_l1_ok["valid"]:
            raise SyntheticRegistrationsError(f"L1 K=1 exact failed: {r_l1_ok['errors']!r}")

        fx_l1_k0 = _FunnelFixture(Path(td) / "l1-k0", level="L1", phase="A-2")
        fx_l1_k0.add_authorization(fx_l1_k0.doc, limit_usd_micros=120 * c_cap - 1)
        r_l1_k0 = fx_l1_k0.write_and_validate()
        l1_k0_cls = sorted({e["class"] for e in r_l1_k0["errors"]})
        if r_l1_k0["valid"] or l1_k0_cls != ["FR-13"]:
            raise SyntheticRegistrationsError(f"L1 K=0 must hit [FR-13], got {l1_k0_cls!r}")

        # 2) A-2 L2 4-arm (900 * c_cap): exact passes; each FR-13 L2 sub-clause triggered ALONE.
        fx_a2_ok = _FunnelFixture(Path(td) / "a2-ok", level="L2", phase="A-2")
        canary_a2 = 6_720_000
        arms_need_a2 = 900 * c_cap
        fx_a2_ok.add_authorization(
            fx_a2_ok.doc,
            limit_usd_micros=canary_a2 + arms_need_a2,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_a2},
                {"part": "arms", "limit_usd_micros": arms_need_a2},
            ],
        )
        r_a2_ok = fx_a2_ok.write_and_validate()
        if not r_a2_ok["valid"]:
            raise SyntheticRegistrationsError(f"A-2 L2 exact failed: {r_a2_ok['errors']!r}")

        # FR-13 L2 sub-clause 1 ALONE: need + canary > limit while need <= arms_limit.
        fx_a2_total_bad = _FunnelFixture(Path(td) / "a2-total-bad", level="L2", phase="A-2")
        fx_a2_total_bad.add_authorization(
            fx_a2_total_bad.doc,
            limit_usd_micros=canary_a2 + arms_need_a2 - 1,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_a2 - 1},
                {"part": "arms", "limit_usd_micros": arms_need_a2},
            ],
        )
        r_a2_total_bad = fx_a2_total_bad.write_and_validate()
        a2_total_bad_cls = sorted({e["class"] for e in r_a2_total_bad["errors"]})
        if r_a2_total_bad["valid"] or a2_total_bad_cls != ["FR-13"]:
            raise SyntheticRegistrationsError(
                f"A-2 L2 total-limit-only short must hit [FR-13], got {a2_total_bad_cls!r}"
            )

        # FR-13 L2 sub-clause 2 ALONE: need > arms_limit while need + canary <= limit.
        fx_a2_arms_bad = _FunnelFixture(Path(td) / "a2-arms-bad", level="L2", phase="A-2")
        fx_a2_arms_bad.add_authorization(
            fx_a2_arms_bad.doc,
            limit_usd_micros=canary_a2 + arms_need_a2,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_a2 + 1},
                {"part": "arms", "limit_usd_micros": arms_need_a2 - 1},
            ],
        )
        r_a2_arms_bad = fx_a2_arms_bad.write_and_validate()
        a2_arms_bad_cls = sorted({e["class"] for e in r_a2_arms_bad["errors"]})
        if r_a2_arms_bad["valid"] or a2_arms_bad_cls != ["FR-13"]:
            raise SyntheticRegistrationsError(
                f"A-2 L2 arms-part-only short must hit [FR-13], got {a2_arms_bad_cls!r}"
            )

        # 3) A-3 L2 5-arm (1,125 * c_cap): exact passes; each FR-13 L2 sub-clause triggered ALONE.
        fx_a3_ok = _FunnelFixture(Path(td) / "a3-ok", level="L2", phase="A-3")
        arms_need_a3 = 1_125 * c_cap
        fx_a3_ok.add_authorization(
            fx_a3_ok.doc,
            limit_usd_micros=canary_a2 + arms_need_a3,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_a2},
                {"part": "arms", "limit_usd_micros": arms_need_a3},
            ],
        )
        r_a3_ok = fx_a3_ok.write_and_validate()
        if not r_a3_ok["valid"]:
            raise SyntheticRegistrationsError(f"A-3 L2 exact failed: {r_a3_ok['errors']!r}")

        fx_a3_total_bad = _FunnelFixture(Path(td) / "a3-total-bad", level="L2", phase="A-3")
        fx_a3_total_bad.add_authorization(
            fx_a3_total_bad.doc,
            limit_usd_micros=canary_a2 + arms_need_a3 - 1,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_a2 - 1},
                {"part": "arms", "limit_usd_micros": arms_need_a3},
            ],
        )
        r_a3_total_bad = fx_a3_total_bad.write_and_validate()
        a3_total_bad_cls = sorted({e["class"] for e in r_a3_total_bad["errors"]})
        if r_a3_total_bad["valid"] or a3_total_bad_cls != ["FR-13"]:
            raise SyntheticRegistrationsError(
                f"A-3 L2 total-limit-only short must hit [FR-13], got {a3_total_bad_cls!r}"
            )

        fx_a3_arms_bad = _FunnelFixture(Path(td) / "a3-arms-bad", level="L2", phase="A-3")
        fx_a3_arms_bad.add_authorization(
            fx_a3_arms_bad.doc,
            limit_usd_micros=canary_a2 + arms_need_a3,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_a2 + 1},
                {"part": "arms", "limit_usd_micros": arms_need_a3 - 1},
            ],
        )
        r_a3_arms_bad = fx_a3_arms_bad.write_and_validate()
        a3_arms_bad_cls = sorted({e["class"] for e in r_a3_arms_bad["errors"]})
        if r_a3_arms_bad["valid"] or a3_arms_bad_cls != ["FR-13"]:
            raise SyntheticRegistrationsError(
                f"A-3 L2 arms-part-only short must hit [FR-13], got {a3_arms_bad_cls!r}"
            )

        # 4) Canary ceiling rounding in FR-13: 240*(4000*2_000_000 + 2000*10_000_001)/10^6 = 6_720_000.48
        #    -> ceil is 6_720_001 (passes) while floor 6_720_000 MUST be refused with [FR-13]!
        fx_ceil_ok = _FunnelFixture(Path(td) / "a2-canary-ceil-ok", level="L2", phase="A-2")
        fx_ceil_ok.doc["cost_metric"]["price_snapshot"]["output_micros_per_mtok"] = 10_000_001
        c_cap_ceil = funnel.c_cap_usd_micros(fx_ceil_ok.pilot, funnel.usage_prices(fx_ceil_ok.doc))
        fx_ceil_ok.doc["caps"]["c_cap_usd_micros"] = c_cap_ceil
        canary_ceil = funnel.budget.compute_canary_limit_usd_micros(2_000_000, 10_000_001)
        if canary_ceil != 6_720_001:
            raise SyntheticRegistrationsError(f"expected canary ceil 6720001, got {canary_ceil}")
        arms_need_ceil = 900 * c_cap_ceil
        fx_ceil_ok.add_authorization(
            fx_ceil_ok.doc,
            limit_usd_micros=canary_ceil + arms_need_ceil,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_ceil},
                {"part": "arms", "limit_usd_micros": arms_need_ceil},
            ],
        )
        r_ceil_ok = fx_ceil_ok.write_and_validate()
        if not r_ceil_ok["valid"]:
            raise SyntheticRegistrationsError(f"A-2 L2 canary ceil exact failed: {r_ceil_ok['errors']!r}")

        fx_ceil_floor = _FunnelFixture(Path(td) / "a2-canary-floor-bad", level="L2", phase="A-2")
        fx_ceil_floor.doc["cost_metric"]["price_snapshot"]["output_micros_per_mtok"] = 10_000_001
        fx_ceil_floor.doc["caps"]["c_cap_usd_micros"] = c_cap_ceil
        fx_ceil_floor.add_authorization(
            fx_ceil_floor.doc,
            limit_usd_micros=(canary_ceil - 1) + arms_need_ceil,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_ceil - 1},
                {"part": "arms", "limit_usd_micros": arms_need_ceil},
            ],
        )
        r_ceil_floor = fx_ceil_floor.write_and_validate()
        canary_floor_cls = sorted({e["class"] for e in r_ceil_floor["errors"]})
        if r_ceil_floor["valid"] or canary_floor_cls != ["FR-13"]:
            raise SyntheticRegistrationsError(
                f"A-2 L2 canary floor must hit [FR-13], got {canary_floor_cls!r}"
            )

        return {
            "ok": True,
            "l1_k1_passed": True,
            "l1_k0_rejected_classes": l1_k0_cls,
            "a2_l2_4arm_exact_passed": True,
            "a2_l2_4arm_short_rejected_classes": a2_total_bad_cls,
            "a2_l2_4arm_total_only_rejected_classes": a2_total_bad_cls,
            "a2_l2_4arm_arms_only_rejected_classes": a2_arms_bad_cls,
            "a3_l2_5arm_exact_passed": True,
            "a3_l2_5arm_short_rejected_classes": a3_total_bad_cls,
            "a3_l2_5arm_total_only_rejected_classes": a3_total_bad_cls,
            "a3_l2_5arm_arms_only_rejected_classes": a3_arms_bad_cls,
            "canary_ceil_usd_micros": canary_ceil,
            "canary_ceil_exact_passed": True,
            "canary_floor_rejected_classes": canary_floor_cls,
        }


def verify_bc3_price_snapshot_c_cap_recomputation() -> dict[str, Any]:
    """Verify L1 and L2 recompute c_cap_usd_micros from their own price_snapshot (not caps.json)."""
    with tempfile.TemporaryDirectory() as td:
        # L1 uses a 2x-cheaper price snapshot than Gate 0; cap_in/cap_out stay inherited from caps.json.
        fx_l1 = _FunnelFixture(Path(td) / "bc3-l1", level="L1", phase="A-2")
        snap_l1 = fx_l1.doc["cost_metric"]["price_snapshot"]
        snap_l1["input_micros_per_mtok"] = 1_000_000
        snap_l1["output_micros_per_mtok"] = 5_000_000
        for cat in snap_l1["other_categories"]:
            cat["micros_per_mtok"] = cat["micros_per_mtok"] // 2
        recomputed_l1 = funnel.c_cap_usd_micros(fx_l1.pilot, funnel.usage_prices(fx_l1.doc))
        if recomputed_l1 == fx_l1.gate0_c_cap:
            raise SyntheticRegistrationsError("test setup did not change L1 c_cap_usd_micros")

        fx_l1.doc["caps"]["c_cap_usd_micros"] = recomputed_l1
        fx_l1.add_authorization(fx_l1.doc)
        r_l1_pass = fx_l1.write_and_validate()
        if not r_l1_pass["valid"]:
            raise SyntheticRegistrationsError(f"BC3 L1 recomputed c_cap failed: {r_l1_pass['errors']!r}")

        # Reusing Gate 0 caps.json c_cap_usd_micros MUST be rejected with ONLY FR-5!
        fx_l1.doc["caps"]["c_cap_usd_micros"] = fx_l1.gate0_c_cap
        r_l1_stale = fx_l1.write_and_validate()
        l1_stale_cls = sorted({e["class"] for e in r_l1_stale["errors"]})
        if r_l1_stale["valid"] or l1_stale_cls != ["FR-5"]:
            raise SyntheticRegistrationsError(f"BC3 L1 stale c_cap must hit [FR-5], got {l1_stale_cls!r}")

        # L2 uses a flagship 2x price snapshot than Gate 0; cap_in/cap_out still from caps.json.
        fx_l2 = _FunnelFixture(Path(td) / "bc3-l2", level="L2", phase="A-2")
        snap_l2 = fx_l2.doc["cost_metric"]["price_snapshot"]
        snap_l2["input_micros_per_mtok"] = 4_000_000
        snap_l2["output_micros_per_mtok"] = 20_000_000
        for cat in snap_l2["other_categories"]:
            cat["micros_per_mtok"] = cat["micros_per_mtok"] * 2
        recomputed_l2 = funnel.c_cap_usd_micros(fx_l2.pilot, funnel.usage_prices(fx_l2.doc))
        fx_l2.doc["caps"]["c_cap_usd_micros"] = recomputed_l2
        canary_l2 = funnel.budget.compute_canary_limit_usd_micros(4_000_000, 20_000_000)
        arms_l2 = 900 * recomputed_l2
        fx_l2.add_authorization(
            fx_l2.doc,
            limit_usd_micros=canary_l2 + arms_l2,
            parts=[
                {"part": "canary", "limit_usd_micros": canary_l2},
                {"part": "arms", "limit_usd_micros": arms_l2},
            ],
        )
        r_l2_pass = fx_l2.write_and_validate()
        if not r_l2_pass["valid"]:
            raise SyntheticRegistrationsError(f"BC3 L2 recomputed c_cap failed: {r_l2_pass['errors']!r}")

        fx_l2.doc["caps"]["c_cap_usd_micros"] = fx_l2.gate0_c_cap
        r_l2_stale = fx_l2.write_and_validate()
        l2_stale_cls = sorted({e["class"] for e in r_l2_stale["errors"]})
        if r_l2_stale["valid"] or l2_stale_cls != ["FR-5"]:
            raise SyntheticRegistrationsError(f"BC3 L2 stale c_cap must hit [FR-5], got {l2_stale_cls!r}")

        return {
            "ok": True,
            "gate0_caps_c_cap_micros": fx_l1.gate0_c_cap,
            "recomputed_l1_c_cap_micros": recomputed_l1,
            "recomputed_l2_c_cap_micros": recomputed_l2,
            "recomputed_l1_passed": True,
            "stale_gate0_c_cap_rejected_classes": l1_stale_cls,
            "recomputed_l2_passed": True,
            "stale_gate0_l2_c_cap_rejected_classes": l2_stale_cls,
        }


def run_lc02b_registrations_suite() -> dict[str, Any]:
    """Execute the full offline synthetic LC-02b registration validation suite."""
    g0 = verify_gate0_r1_to_r20()
    fn = verify_funnel_fr1_to_fr14()
    fr13 = verify_fr13_budget_boundaries()
    bc3 = verify_bc3_price_snapshot_c_cap_recomputation()
    return {
        "ok": True,
        "gate0": g0,
        "funnel": fn,
        "fr13": fr13,
        "bc3": bc3,
    }
