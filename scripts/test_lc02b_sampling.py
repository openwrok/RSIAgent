#!/usr/bin/env python3
"""Offline full-size synthetic sampling verification tests (plan2:LC-02b, plan2:AM-44, plan2:D-80)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
import unittest
from unittest import mock
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLING_PATH = REPO_ROOT / "eval" / "lc02b" / "sampling.py"


def _load_sampling() -> Any:
    mod_name = "rsia_lc02b_sampling"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(mod_name, SAMPLING_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    prev, sys.dont_write_bytecode = sys.dont_write_bytecode, True
    try:
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = prev
    return mod


class Lc02bSyntheticSamplingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_sampling()

    def test_gate0_full_size_80_cluster_sampling_commitments_and_determinism(self) -> None:
        pools = self.mod.build_synthetic_pools()
        rep = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            pools["holdout_batch1"],
            exposed_ids=(),
            sampler_seed="100001",
            signflip_seed="200002",
        )
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["pilot_count"], 25)
        self.assertEqual(rep["main_count"], 80)
        self.assertEqual(sorted(rep["main_quotas"].values()), [20, 20, 20, 20])
        self.assertEqual(len(set(rep["main_clusters"])), 80)
        self.assertEqual(len(rep["main_execution_order"]), 80)
        self.assertEqual(rep["arm_order_runs_checked"], 240)
        self.assertEqual(len(rep["dev_pool_sha256"]), 64)
        self.assertEqual(len(rep["holdout_pool_sha256"]), 64)

        # Deterministic re-run produces identical cluster sets, order, and digests.
        rep2 = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            pools["holdout_batch1"],
            exposed_ids=(),
            sampler_seed="100001",
            signflip_seed="200002",
        )
        self.assertEqual(rep, rep2)

    def test_l2_full_size_75_cluster_sampling_l1_30_and_cross_repo_b0x_donors(self) -> None:
        pools = self.mod.build_synthetic_pools()
        rep = self.mod.verify_l2_full_size_sampling(
            pools["dev_funnel"],
            pools["holdout_batch2"],
            exposed_ids=(),
            sampler_seed="300003",
            signflip_seed="400004",
            arms=("A", "B0", "Mem-Min"),
        )
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["l1_count"], 30)
        self.assertEqual(rep["l2_count"], 75)
        self.assertEqual(sorted(rep["l2_quotas"].values()), [18, 19, 19, 19])
        self.assertEqual(len(set(rep["l2_clusters"])), 75)
        self.assertEqual(rep["b0x_donor_count"], 75)
        # Every B0x donor must be cross-repository and form a bijection over the 75 clusters.
        donor_targets = set()
        donor_sources = set()
        for entry in rep["b0x_donors"]:
            self.assertNotEqual(entry["cluster_id"], entry["donor_cluster_id"])
            self.assertNotEqual(entry["repo_url"], entry["donor_repo_url"])
            donor_targets.add(entry["cluster_id"])
            donor_sources.add(entry["donor_cluster_id"])
        self.assertEqual(donor_targets, set(rep["l2_clusters"]))
        self.assertEqual(donor_sources, set(rep["l2_clusters"]))

    def test_multi_batch_exposure_filtering_prevents_reuse_and_refuses_shortfall(self) -> None:
        pools = self.mod.build_synthetic_pools()
        # Combined holdout pool across Batch 1 (80) + Batch 2 (76) + Batch 3 (76) = 232 (4 x 58).
        combined = pools["holdout_all_batches"]

        # 1) Gate 0 draws 80 from combined (0 exposed).
        g0 = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            combined,
            exposed_ids=(),
            sampler_seed="100001",
            signflip_seed="200002",
        )
        exposed_after_g0 = self.mod.sampler.collect_exposure_set(
            [{"cluster_id": cid} for cid in g0["main_clusters"]]
        )
        self.assertEqual(len(exposed_after_g0), 80)

        # 2) A-2 L2 draws 75 excluding the 80 Gate 0 clusters -> strictly zero overlap!
        l2_a2 = self.mod.verify_l2_full_size_sampling(
            pools["dev_funnel"],
            combined,
            exposed_ids=exposed_after_g0,
            sampler_seed="300003",
            signflip_seed="400004",
            arms=("A", "B0", "Mem-Min"),
        )
        self.assertTrue(set(g0["main_clusters"]).isdisjoint(set(l2_a2["l2_clusters"])))
        self.assertEqual(l2_a2["excluded_count"], 80)

        # 3) A-3 L2 draws 75 excluding both Gate 0 (80) and A-2 L2 (75) -> strictly zero overlap!
        exposed_after_a2 = self.mod.sampler.collect_exposure_set(
            exposed_after_g0 + l2_a2["l2_clusters"]
        )
        self.assertEqual(len(exposed_after_a2), 155)
        l2_a3 = self.mod.verify_l2_full_size_sampling(
            pools["dev_funnel"],
            combined,
            exposed_ids=exposed_after_a2,
            sampler_seed="500005",
            signflip_seed="600006",
            arms=("A", "B0", "B1", "C", "B0+C"),
        )
        self.assertTrue(set(exposed_after_a2).isdisjoint(set(l2_a3["l2_clusters"])))
        self.assertEqual(l2_a3["excluded_count"], 155)

        # 4) Gate 0 on combined pool with 20 exposed clusters MUST succeed while excluding all 20!
        pre_exposed = list(combined[next(iter(combined))][:20])
        g0_with_exp = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            combined,
            exposed_ids=pre_exposed,
            sampler_seed="100001",
            signflip_seed="200002",
        )
        self.assertEqual(g0_with_exp["excluded_count"], 20)
        self.assertTrue(set(pre_exposed).isdisjoint(set(g0_with_exp["main_clusters"])))

        # 5) Exposing 1 cluster from an exact 80-cluster Batch 1 pool MUST refuse fail-closed (19 < 20)!
        one_exposed = [pools["holdout_batch1"][next(iter(pools["holdout_batch1"]))][0]]
        with self.assertRaises(self.mod.SyntheticSamplingError):
            self.mod.verify_gate0_full_size_sampling(
                pools["dev_gate0"],
                pools["holdout_batch1"],
                exposed_ids=one_exposed,
                sampler_seed="100001",
                signflip_seed="200002",
            )

    def test_am44_disjointness_and_repo_count_violations_refused(self) -> None:
        pools = self.mod.build_synthetic_pools()
        dev_repos = list(pools["dev_gate0"].keys())
        holdout_repos = list(pools["holdout_batch1"].keys())

        # 1) Overlapping repo URL between dev and holdout MUST be refused (AM-44).
        bad_holdout = dict(pools["holdout_batch1"])
        first_h = holdout_repos[0]
        bad_holdout[dev_repos[0]] = bad_holdout.pop(first_h)
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "disjoint"):
            self.mod.verify_gate0_full_size_sampling(
                pools["dev_gate0"],
                bad_holdout,
                sampler_seed="100001",
                signflip_seed="200002",
            )

        # 2) Overlapping cluster_id between dev and holdout MUST be refused.
        dup_id_holdout = {k: list(v) for k, v in pools["holdout_batch1"].items()}
        dup_id_holdout[holdout_repos[0]][0] = pools["dev_gate0"][dev_repos[0]][0]
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "cluster"):
            self.mod.verify_gate0_full_size_sampling(
                pools["dev_gate0"],
                dup_id_holdout,
                sampler_seed="100001",
                signflip_seed="200002",
            )

        # 3) Fewer than 2 dev repos for Gate 0 MUST be refused; fewer than 5 dev repos for L2 MUST be refused.
        one_dev = {dev_repos[0]: list(pools["dev_gate0"][dev_repos[0]]) + [f"extra-{i}" for i in range(15)]}
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "dev"):
            self.mod.verify_gate0_full_size_sampling(
                one_dev,
                pools["holdout_batch1"],
                sampler_seed="100001",
                signflip_seed="200002",
            )
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "dev"):
            self.mod.verify_l2_full_size_sampling(
                pools["dev_gate0"],  # only 2 dev repos; L1/L2 requires >= 5!
                pools["holdout_batch2"],
                sampler_seed="300003",
                signflip_seed="400004",
                arms=("A", "B0", "Mem-Min"),
            )

        # 4) Holdout repo count != 4 MUST be refused.
        three_holdout = {k: list(v) + [f"x-{k[-1]}-{i}" for i in range(10)] for k, v in list(pools["holdout_batch1"].items())[:3]}
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "requires exactly 4"):
            self.mod.verify_gate0_full_size_sampling(
                pools["dev_gate0"],
                three_holdout,
                sampler_seed="100001",
                signflip_seed="200002",
            )

    def test_75_vs_76_cluster_pool_quota_shortfall_and_seed_commitment_mismatch(self) -> None:
        pools = self.mod.build_synthetic_pools()
        holdout_repos = list(pools["holdout_batch2"].keys())
        seeds = [str(700000 + i) for i in range(20)]
        stats = self.mod.verify_75_vs_76_quota_shortfall(holdout_repos, seeds)
        self.assertEqual(stats["pool76_passed"], 20)
        self.assertEqual(stats["pool76_failed"], 0)
        # On a (19,19,19,18) pool, seeds assigning quota 19 to the 18-cluster repo MUST fail!
        self.assertGreater(stats["pool75_failed"], 0)
        self.assertGreater(stats["pool75_passed"], 0)
        self.assertEqual(stats["pool75_passed"] + stats["pool75_failed"], 20)

        # Seed commitment mismatch MUST raise SyntheticSamplingError.
        with self.assertRaises(self.mod.SyntheticSamplingError):
            self.mod.verify_seed_commitment_pair(
                "100001",
                "200002",
                expected_sampler_sha256="0" * 64,
                expected_signflip_sha256=self.mod.sampler.seed_digest("200002"),
            )

    def test_full_lc02b_sampling_suite_passes_end_to_end(self) -> None:
        report = self.mod.run_lc02b_sampling_suite()
        self.assertTrue(report["ok"])
        self.assertTrue(report["golden_verified"])
        self.assertEqual(report["gate0"]["main_count"], 80)
        self.assertEqual(report["l2_a2"]["l2_count"], 75)
        self.assertEqual(report["l2_a3"]["l2_count"], 75)
        self.assertEqual(report["cross_batch_overlap"], 0)
        self.assertEqual(report["quota_75_vs_76"]["pool76_passed"], 20)
        self.assertGreater(report["quota_75_vs_76"]["pool75_failed"], 0)
        with mock.patch.object(
            self.mod.sampler, "verify_golden_file", return_value={"status": "failed", "vectors_verified": 0}
        ):
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.run_lc02b_sampling_suite()


if __name__ == "__main__":
    unittest.main()
