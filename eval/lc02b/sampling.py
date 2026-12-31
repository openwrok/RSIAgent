"""Offline full-size synthetic sampling verification harness (plan2:LC-02b).

Verifies full-size Gate 0 (80-cluster 4x20 holdout + 25-cluster dev pilot) and
funnel L1/L2 (30-cluster dev L1 + 75-cluster 4-repo quota holdout L2 + cross-repo
B0x donor bijection) sampling, strict AM-44 repository and cluster disjointness,
multi-batch exposure filtering, the 76-cluster vs 75-cluster quota shortfall
property (plan2:D-80), and external registration seed/pool commitment checks
using deterministic synthetic test-only fixtures. Zero paid calls; never uses
or emits confidential seeds.

Python 3.12 standard library only. Covers plan2:LC-02b, plan2:AM-44, plan2:D-80,
plan2:G0-04, and plan2:D-55.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _load_sampler() -> Any:
    mod_name = "rsia_sampler_sha256_rank"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    path = REPO_ROOT / "scripts" / "sampler_sha256_rank.py"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


sampler = _load_sampler()

GATE0_MIN_DEV_REPOS = 2
FUNNEL_MIN_DEV_REPOS = 5
REQUIRED_HOLDOUT_REPOS = 4
GATE0_PILOT_COUNT = 25
GATE0_MAIN_COUNT = 80
FUNNEL_L1_COUNT = 30
FUNNEL_L2_COUNT = 75

# Pre-committed test-only seed SHA-256 pairs for run_lc02b_sampling_suite().
# These represent external registration commitments rather than self-computed hashes.
SYNTHETIC_TEST_SEED_COMMITMENTS: dict[str, tuple[str, str]] = {
    "gate0": (
        "97c489b6c1231ecd9fac99df40e60cec000a70a057d5971fb520c578da8e8841",
        "f7de759d21a3db33d04b64e3504c7c6e17ce10d98885eef51339364ea0a9f40b",
    ),
    "l2_a2": (
        "5815c4e9b7b47071c31bafabc84d250ade31d5703194303d4e97fbb02395dc79",
        "87b129e726884d828b179dd5a47df98b0d189affa5c2f5d54f59d47e0c2a8ff7",
    ),
    "l2_a3": (
        "f186598fa8b6a24199baf9ceb60ae65e57704c74ee5b26bbe57ff86b3c532cdc",
        "f9c886ac113c7e642191f984e7b57255836be087bd28d5f03b5154c91663d5ea",
    ),
}


class SyntheticSamplingError(ValueError):
    """Raised when synthetic full-size sampling checks detect a violation."""


def build_synthetic_pools() -> dict[str, dict[str, list[str]]]:
    """Construct deterministic offline full-size synthetic dev and holdout pools.

    All repository URLs use RFC 2606 `.invalid` synthetic domains and test-only
    identifiers. Batch sizes follow plan2:D-80:
      - dev_gate0: 2 repos x 15 clusters (30 total; pilot draws 25)
      - dev_funnel: 5 repos x 8 clusters (40 total; L1 draws 30)
      - holdout_batch1: 4 disjoint repos x 20 clusters (80 total)
      - holdout_batch2: 4 disjoint repos x 19 clusters (76 total)
      - holdout_batch3: 4 disjoint repos x 19 clusters (76 total)
      - holdout_all_batches: 4 disjoint repos x 58 clusters (232 total)
    """
    dev_gate0_repos = [
        "https://example.invalid/dev/repo-a",
        "https://example.invalid/dev/repo-b",
    ]
    dev_funnel_repos = [
        f"https://example.invalid/dev/repo-{ch}" for ch in ("a", "b", "c", "d", "e")
    ]
    holdout_repos = [
        f"https://example.invalid/holdout/repo-{idx}" for idx in range(1, 5)
    ]

    dev_gate0 = {
        repo: [f"syn-dev-g0-r{ridx}-c{cidx:03d}" for cidx in range(1, 16)]
        for ridx, repo in enumerate(dev_gate0_repos, 1)
    }
    dev_funnel = {
        repo: [f"syn-dev-fn-r{ridx}-c{cidx:03d}" for cidx in range(1, 9)]
        for ridx, repo in enumerate(dev_funnel_repos, 1)
    }
    holdout_batch1 = {
        repo: [f"syn-ho-b1-r{ridx}-c{cidx:03d}" for cidx in range(1, 21)]
        for ridx, repo in enumerate(holdout_repos, 1)
    }
    holdout_batch2 = {
        repo: [f"syn-ho-b2-r{ridx}-c{cidx:03d}" for cidx in range(1, 20)]
        for ridx, repo in enumerate(holdout_repos, 1)
    }
    holdout_batch3 = {
        repo: [f"syn-ho-b3-r{ridx}-c{cidx:03d}" for cidx in range(1, 20)]
        for ridx, repo in enumerate(holdout_repos, 1)
    }
    holdout_all_batches = {
        repo: holdout_batch1[repo] + holdout_batch2[repo] + holdout_batch3[repo]
        for repo in holdout_repos
    }
    return {
        "dev_gate0": dev_gate0,
        "dev_funnel": dev_funnel,
        "holdout_batch1": holdout_batch1,
        "holdout_batch2": holdout_batch2,
        "holdout_batch3": holdout_batch3,
        "holdout_all_batches": holdout_all_batches,
    }


def commitments_from_registration(registration: Mapping[str, Any]) -> tuple[str, str]:
    """Extract and validate (sampler_seed_sha256, signflip_seed_sha256) from a registration mapping."""
    if not isinstance(registration, Mapping):
        raise SyntheticSamplingError("registration must be a JSON object mapping")
    sampler_block = registration.get("sampler_commitment")
    if not isinstance(sampler_block, Mapping):
        raise SyntheticSamplingError("registration missing sampler_commitment object")
    raw_sampler_sha = sampler_block.get("seed_sha256")
    raw_signflip_sha = registration.get("signflip_seed_sha256")
    try:
        sampler_sha = sampler.validate_sha256_hex(
            raw_sampler_sha, label="sampler_commitment.seed_sha256"
        )
        signflip_sha = sampler.validate_sha256_hex(
            raw_signflip_sha, label="signflip_seed_sha256"
        )
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"invalid registration seed commitment: {exc}") from exc
    return sampler_sha, signflip_sha


def commitments_from_registration_file(path: Path) -> tuple[str, str]:
    """Load and validate seed commitments from a registration JSON file."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise SyntheticSamplingError(f"failed to read registration file {path}: {exc}") from exc
    try:
        payload = sampler.loads_strict_json(raw)
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"invalid registration JSON in {path}: {exc}") from exc
    return commitments_from_registration(payload)


def verify_repo_disjointness(
    dev_repos: Sequence[str],
    holdout_repos: Sequence[str],
    *,
    min_dev_repos: int,
    required_holdout_repos: int = REQUIRED_HOLDOUT_REPOS,
) -> None:
    """Enforce repository counts, uniqueness, and strict AM-44 dev/holdout disjointness."""
    dev_set = set(dev_repos)
    holdout_set = set(holdout_repos)
    if len(dev_set) != len(dev_repos):
        raise SyntheticSamplingError("duplicate repository in dev_repositories")
    if len(holdout_set) != len(holdout_repos):
        raise SyntheticSamplingError("duplicate repository in holdout_repositories")
    if len(dev_set) < min_dev_repos:
        raise SyntheticSamplingError(
            f"dev_repositories requires at least {min_dev_repos} repositories, got {len(dev_set)}"
        )
    if len(holdout_set) != required_holdout_repos:
        raise SyntheticSamplingError(
            f"holdout_repositories requires exactly {required_holdout_repos} repositories, got {len(holdout_set)}"
        )
    overlap = sorted(dev_set & holdout_set)
    if overlap:
        raise SyntheticSamplingError(
            f"dev_repositories and holdout_repositories must be disjoint (AM-44); overlap={overlap!r}"
        )


def verify_cluster_id_disjointness(
    dev_by_repo: Mapping[str, Sequence[str]],
    holdout_by_repo: Mapping[str, Sequence[str]],
) -> None:
    """Enforce zero cluster_id overlap between dev and holdout pools."""
    dev_ids = {cid for ids in dev_by_repo.values() for cid in ids}
    holdout_ids = {cid for ids in holdout_by_repo.values() for cid in ids}
    overlap = sorted(dev_ids & holdout_ids)
    if overlap:
        raise SyntheticSamplingError(
            f"dev and holdout pools share cluster IDs: {overlap[:5]!r}"
        )


def verify_seed_commitment_pair(
    sampler_seed: str,
    signflip_seed: str,
    *,
    expected_sampler_sha256: str,
    expected_signflip_sha256: str,
) -> dict[str, Any]:
    """Verify {sampler_seed, signflip_seed} against external SHA-256 commitments."""
    try:
        return sampler.verify_seeds(
            {"sampler_seed": sampler_seed, "signflip_seed": signflip_seed},
            expected_sampler_seed_sha256=expected_sampler_sha256,
            expected_signflip_seed_sha256=expected_signflip_sha256,
        )
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"seed commitment verification failed: {exc}") from exc


def verify_gate0_full_size_sampling(
    dev_by_repo: Mapping[str, Sequence[str]],
    holdout_by_repo: Mapping[str, Sequence[str]],
    *,
    exposed_ids: Sequence[str] = (),
    sampler_seed: str,
    signflip_seed: str,
    expected_sampler_seed_sha256: str,
    expected_signflip_seed_sha256: str,
) -> dict[str, Any]:
    """Run full-size Gate 0 synthetic sampling: 25 pilot (dev) + 80 main (4x20 holdout)."""
    verify_repo_disjointness(
        list(dev_by_repo.keys()),
        list(holdout_by_repo.keys()),
        min_dev_repos=GATE0_MIN_DEV_REPOS,
    )
    verify_cluster_id_disjointness(dev_by_repo, holdout_by_repo)

    verify_seed_commitment_pair(
        sampler_seed,
        signflip_seed,
        expected_sampler_sha256=expected_sampler_seed_sha256,
        expected_signflip_sha256=expected_signflip_seed_sha256,
    )

    dev_flat = [cid for ids in dev_by_repo.values() for cid in ids]
    holdout_flat = [cid for ids in holdout_by_repo.values() for cid in ids]
    try:
        dev_pool_commit = sampler.commit_pool(dev_flat)
        holdout_pool_commit = sampler.commit_pool(holdout_flat)
        pilot_draw = sampler.draw_stratified(
            dev_by_repo,
            sampler_seed,
            "pilot",
            GATE0_PILOT_COUNT,
        )
        main_draw = sampler.draw_stratified(
            holdout_by_repo,
            sampler_seed,
            "main",
            GATE0_MAIN_COUNT,
            exposed_ids=exposed_ids,
        )
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"Gate 0 stratified draw failed: {exc}") from exc

    if sorted(main_draw["quotas"].values()) != [20, 20, 20, 20]:
        raise SyntheticSamplingError(f"unexpected Gate 0 main quotas: {main_draw['quotas']!r}")
    exposed_set = set(exposed_ids)
    if any(cid in exposed_set for cid in main_draw["clusters"]):
        raise SyntheticSamplingError("exposed cluster leaked into Gate 0 main draw")

    try:
        exec_order = sampler.order_clusters(main_draw["clusters"], sampler_seed)["clusters"]
        arms = ("no_mem_matched", "mem_min")
        arm_runs_checked = 0
        for cid in exec_order:
            for run_idx in range(3):
                ordered = sampler.arm_order(cid, run_idx, arms, sampler_seed)["arms"]
                if sorted(ordered) != sorted(arms):
                    raise SyntheticSamplingError(f"invalid arm_order for {cid} run {run_idx}")
                arm_runs_checked += 1
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"Gate 0 ordering failed: {exc}") from exc

    return {
        "ok": True,
        "pilot_count": pilot_draw["count"],
        "pilot_clusters": pilot_draw["clusters"],
        "pilot_clusters_sha256": pilot_draw["clusters_sha256"],
        "main_count": main_draw["count"],
        "main_quotas": main_draw["quotas"],
        "main_clusters": main_draw["clusters"],
        "main_clusters_sha256": main_draw["clusters_sha256"],
        "main_execution_order": exec_order,
        "arm_order_runs_checked": arm_runs_checked,
        "excluded_count": main_draw["excluded_count"],
        "exposure_set_sha256": main_draw["exposure_set_sha256"],
        "dev_pool_sha256": dev_pool_commit["sha256"],
        "holdout_pool_sha256": holdout_pool_commit["sha256"],
        "sampler_seed_sha256": expected_sampler_seed_sha256,
        "signflip_seed_sha256": expected_signflip_seed_sha256,
    }


def verify_l2_full_size_sampling(
    dev_by_repo: Mapping[str, Sequence[str]],
    holdout_by_repo: Mapping[str, Sequence[str]],
    *,
    exposed_ids: Sequence[str] = (),
    sampler_seed: str,
    signflip_seed: str,
    expected_sampler_seed_sha256: str,
    expected_signflip_seed_sha256: str,
    arms: Sequence[str],
) -> dict[str, Any]:
    """Run full-size funnel L1/L2 sampling: 30 L1 (dev >=5 repos) + 75 L2 (4 repos) + B0x donors."""
    verify_repo_disjointness(
        list(dev_by_repo.keys()),
        list(holdout_by_repo.keys()),
        min_dev_repos=FUNNEL_MIN_DEV_REPOS,
    )
    verify_cluster_id_disjointness(dev_by_repo, holdout_by_repo)

    verify_seed_commitment_pair(
        sampler_seed,
        signflip_seed,
        expected_sampler_sha256=expected_sampler_seed_sha256,
        expected_signflip_sha256=expected_signflip_seed_sha256,
    )

    dev_flat = [cid for ids in dev_by_repo.values() for cid in ids]
    holdout_flat = [cid for ids in holdout_by_repo.values() for cid in ids]
    try:
        dev_pool_commit = sampler.commit_pool(dev_flat)
        holdout_pool_commit = sampler.commit_pool(holdout_flat)
        l1_draw = sampler.draw_stratified(
            dev_by_repo,
            sampler_seed,
            "l1",
            FUNNEL_L1_COUNT,
        )
        l2_draw = sampler.draw_stratified(
            holdout_by_repo,
            sampler_seed,
            "l2",
            FUNNEL_L2_COUNT,
            exposed_ids=exposed_ids,
        )
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"funnel stratified draw failed: {exc}") from exc

    if sorted(l2_draw["quotas"].values()) != [18, 19, 19, 19]:
        raise SyntheticSamplingError(f"unexpected L2 quotas: {l2_draw['quotas']!r}")
    exposed_set = set(exposed_ids)
    if any(cid in exposed_set for cid in l2_draw["clusters"]):
        raise SyntheticSamplingError("exposed cluster leaked into L2 draw")

    try:
        exec_order = sampler.order_clusters(l2_draw["clusters"], sampler_seed)["clusters"]
        for cid in exec_order:
            for run_idx in range(3):
                ordered = sampler.arm_order(cid, run_idx, arms, sampler_seed)["arms"]
                if sorted(ordered) != sorted(arms):
                    raise SyntheticSamplingError(f"invalid L2 arm_order for {cid} run {run_idx}")

        holdout_repos_ordered = list(holdout_by_repo.keys())
        donors_result = sampler.b0x_donors(
            holdout_repos_ordered,
            l2_draw["per_repo"],
            sampler_seed,
        )
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"funnel ordering or donor assignment failed: {exc}") from exc

    if donors_result["total_clusters"] != FUNNEL_L2_COUNT:
        raise SyntheticSamplingError("b0x_donors count mismatch")
    for entry in donors_result["donors"]:
        if entry["repo_url"] == entry["donor_repo_url"]:
            raise SyntheticSamplingError("b0x_donors assigned same-repository donor")

    return {
        "ok": True,
        "l1_count": l1_draw["count"],
        "l1_clusters": l1_draw["clusters"],
        "l1_clusters_sha256": l1_draw["clusters_sha256"],
        "l2_count": l2_draw["count"],
        "l2_quotas": l2_draw["quotas"],
        "l2_clusters": l2_draw["clusters"],
        "l2_clusters_sha256": l2_draw["clusters_sha256"],
        "l2_execution_order": exec_order,
        "excluded_count": l2_draw["excluded_count"],
        "exposure_set_sha256": l2_draw["exposure_set_sha256"],
        "dev_pool_sha256": dev_pool_commit["sha256"],
        "holdout_pool_sha256": holdout_pool_commit["sha256"],
        "sampler_seed_sha256": expected_sampler_seed_sha256,
        "signflip_seed_sha256": expected_signflip_seed_sha256,
        "b0x_donor_count": len(donors_result["donors"]),
        "b0x_donors": donors_result["donors"],
    }


def verify_75_vs_76_quota_shortfall(
    holdout_repos: Sequence[str],
    seeds: Sequence[str],
) -> dict[str, Any]:
    """Verify plan2:D-80: 4x19=76 pool succeeds for all seeds; (19,19,19,18)=75 fails when repo 4 gets quota 19."""
    if len(holdout_repos) != REQUIRED_HOLDOUT_REPOS:
        raise SyntheticSamplingError("expected exactly 4 holdout repos")
    pool76 = {
        repo: [f"q76-r{idx}-c{c:02d}" for c in range(1, 20)]
        for idx, repo in enumerate(holdout_repos, 1)
    }
    pool75 = {
        repo: [f"q75-r{idx}-c{c:02d}" for c in range(1, 20 if idx < 4 else 19)]
        for idx, repo in enumerate(holdout_repos, 1)
    }
    pool76_passed = 0
    pool76_failed = 0
    pool75_passed = 0
    pool75_failed = 0
    pool75_failed_seeds: list[str] = []
    for seed in seeds:
        try:
            sampler.draw_stratified(pool76, seed, "l2", FUNNEL_L2_COUNT)
            pool76_passed += 1
        except sampler.SamplerError:
            pool76_failed += 1
        try:
            sampler.draw_stratified(pool75, seed, "l2", FUNNEL_L2_COUNT)
            pool75_passed += 1
        except sampler.SamplerError:
            pool75_failed += 1
            pool75_failed_seeds.append(seed)
    return {
        "pool76_passed": pool76_passed,
        "pool76_failed": pool76_failed,
        "pool75_passed": pool75_passed,
        "pool75_failed": pool75_failed,
        "pool75_failed_seeds": pool75_failed_seeds,
    }


def run_lc02b_sampling_suite() -> dict[str, Any]:
    """Execute the complete offline synthetic LC-02b sampling verification suite."""
    try:
        golden = sampler.verify_golden_file()
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"sampler golden verification raised: {exc}") from exc
    if golden.get("status") != "ok" or golden.get("vectors_verified", 0) < 1:
        raise SyntheticSamplingError(f"sampler golden vectors failed: {golden!r}")

    pools = build_synthetic_pools()
    combined = pools["holdout_all_batches"]

    g0_s, g0_f = SYNTHETIC_TEST_SEED_COMMITMENTS["gate0"]
    gate0 = verify_gate0_full_size_sampling(
        pools["dev_gate0"],
        combined,
        exposed_ids=(),
        sampler_seed="100001",
        signflip_seed="200002",
        expected_sampler_seed_sha256=g0_s,
        expected_signflip_seed_sha256=g0_f,
    )
    try:
        exposed_1 = sampler.collect_exposure_set(gate0["main_clusters"])
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"exposure collection after Gate 0 failed: {exc}") from exc

    a2_s, a2_f = SYNTHETIC_TEST_SEED_COMMITMENTS["l2_a2"]
    l2_a2 = verify_l2_full_size_sampling(
        pools["dev_funnel"],
        combined,
        exposed_ids=exposed_1,
        sampler_seed="300003",
        signflip_seed="400004",
        expected_sampler_seed_sha256=a2_s,
        expected_signflip_seed_sha256=a2_f,
        arms=("A", "B0", "Mem-Min"),
    )
    try:
        exposed_2 = sampler.collect_exposure_set(exposed_1 + l2_a2["l2_clusters"])
    except sampler.SamplerError as exc:
        raise SyntheticSamplingError(f"exposure collection after A-2 L2 failed: {exc}") from exc

    a3_s, a3_f = SYNTHETIC_TEST_SEED_COMMITMENTS["l2_a3"]
    l2_a3 = verify_l2_full_size_sampling(
        pools["dev_funnel"],
        combined,
        exposed_ids=exposed_2,
        sampler_seed="500005",
        signflip_seed="600006",
        expected_sampler_seed_sha256=a3_s,
        expected_signflip_seed_sha256=a3_f,
        arms=("A", "B0", "B1", "C", "B0+C"),
    )

    s_g0 = set(gate0["main_clusters"])
    s_a2 = set(l2_a2["l2_clusters"])
    s_a3 = set(l2_a3["l2_clusters"])
    cross_overlap = len(s_g0 & s_a2) + len(s_g0 & s_a3) + len(s_a2 & s_a3)
    if cross_overlap != 0:
        raise SyntheticSamplingError(f"cross-batch holdout cluster overlap detected: {cross_overlap}")

    quota_stats = verify_75_vs_76_quota_shortfall(
        list(combined.keys()), [str(700000 + i) for i in range(20)]
    )
    if quota_stats["pool76_failed"] != 0 or quota_stats["pool75_failed"] == 0:
        raise SyntheticSamplingError(f"unexpected 75 vs 76 quota stats: {quota_stats!r}")

    return {
        "ok": True,
        "golden_verified": True,
        "gate0": gate0,
        "l2_a2": l2_a2,
        "l2_a3": l2_a3,
        "cross_batch_overlap": cross_overlap,
        "quota_75_vs_76": quota_stats,
    }
