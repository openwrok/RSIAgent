#!/usr/bin/env python3
"""Offline full-size synthetic sampling verification tests (plan2:LC-02b, plan2:AM-44, plan2:D-80)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
SAMPLING_PATH = REPO_ROOT / "eval" / "lc02b" / "sampling.py"

# Pre-committed test-only seed SHA-256 digests (for synthetic test seeds only; never real seeds).
TEST_REG_GATE0 = {
    "sampler_commitment": {
        "seed_sha256": "97c489b6c1231ecd9fac99df40e60cec000a70a057d5971fb520c578da8e8841"
    },
    "signflip_seed_sha256": "f7de759d21a3db33d04b64e3504c7c6e17ce10d98885eef51339364ea0a9f40b",
}
TEST_REG_A2 = {
    "sampler_commitment": {
        "seed_sha256": "5815c4e9b7b47071c31bafabc84d250ade31d5703194303d4e97fbb02395dc79"
    },
    "signflip_seed_sha256": "87b129e726884d828b179dd5a47df98b0d189affa5c2f5d54f59d47e0c2a8ff7",
}
TEST_REG_A3 = {
    "sampler_commitment": {
        "seed_sha256": "f186598fa8b6a24199baf9ceb60ae65e57704c74ee5b26bbe57ff86b3c532cdc"
    },
    "signflip_seed_sha256": "f9c886ac113c7e642191f984e7b57255836be087bd28d5f03b5154c91663d5ea",
}

# Pinned expected clusters_sha256 and boundary slices for the three synthetic batches
# under fixed test seeds ("100001", "300003", "500005") and exact purpose strings
# ("pilot", "main", "l1", "l2"). Any mutation to a purpose string or seed fails these checks.
EXPECTED_GATE0_PILOT_SHA = "984f22381e7d35e7df8418b0beb5fdff71571d53681a26f01a9bcf75443d8adf"
EXPECTED_GATE0_PILOT_FIRST3 = [
    "syn-dev-g0-r2-c003",
    "syn-dev-g0-r2-c006",
    "syn-dev-g0-r1-c015",
]
EXPECTED_GATE0_MAIN_COMBINED_SHA = "1abc072af8e12cd477075f8891d8ec91e23b7a81a53aa916c747dd57381a54f7"
EXPECTED_GATE0_MAIN_COMBINED_FIRST3 = [
    "syn-ho-b1-r3-c010",
    "syn-ho-b2-r1-c005",
    "syn-ho-b3-r4-c012",
]
EXPECTED_A2_L1_SHA = "87c62e06df6085d8f00f3173083d4a0983c2a36af99afc37f7c0027d1e27c12a"
EXPECTED_A2_L1_FIRST3 = [
    "syn-dev-fn-r1-c002",
    "syn-dev-fn-r4-c007",
    "syn-dev-fn-r2-c007",
]
EXPECTED_A2_L2_COMBINED_SHA = "d5fc579f6f371bd5e2d6b28381ec2ce86ed1a3a5503ecbdc50b14898ec9b6553"
EXPECTED_A2_L2_COMBINED_FIRST3 = [
    "syn-ho-b3-r2-c012",
    "syn-ho-b3-r4-c003",
    "syn-ho-b1-r1-c013",
]
EXPECTED_A3_L1_SHA = "fefbe520f2ab3c286cc2d0a0d1979985ca6ea81f2f6c409d90a685cb5dba9adf"
EXPECTED_A3_L1_FIRST3 = [
    "syn-dev-fn-r3-c007",
    "syn-dev-fn-r2-c008",
    "syn-dev-fn-r4-c005",
]
EXPECTED_A3_L2_COMBINED_SHA = "cdf54d651d2663e5be847d2f6170710da5cccdbc81c5176681de3b8ce6aa4af5"
EXPECTED_A3_L2_COMBINED_FIRST3 = [
    "syn-ho-b2-r1-c004",
    "syn-ho-b3-r4-c011",
    "syn-ho-b1-r3-c013",
]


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
        exp_sampler, exp_signflip = self.mod.commitments_from_registration(TEST_REG_GATE0)
        rep = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            pools["holdout_all_batches"],
            exposed_ids=(),
            sampler_seed="100001",
            signflip_seed="200002",
            expected_sampler_seed_sha256=exp_sampler,
            expected_signflip_seed_sha256=exp_signflip,
        )
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["pilot_count"], 25)
        self.assertEqual(rep["pilot_clusters_sha256"], EXPECTED_GATE0_PILOT_SHA)
        self.assertEqual(rep["pilot_clusters"][:3], EXPECTED_GATE0_PILOT_FIRST3)
        self.assertEqual(rep["main_count"], 80)
        self.assertEqual(rep["main_clusters_sha256"], EXPECTED_GATE0_MAIN_COMBINED_SHA)
        self.assertEqual(rep["main_clusters"][:3], EXPECTED_GATE0_MAIN_COMBINED_FIRST3)
        self.assertEqual(sorted(rep["main_quotas"].values()), [20, 20, 20, 20])
        self.assertEqual(len(set(rep["main_clusters"])), 80)
        self.assertEqual(len(rep["main_execution_order"]), 80)
        self.assertEqual(rep["arm_order_runs_checked"], 240)
        self.assertEqual(len(rep["dev_pool_sha256"]), 64)
        self.assertEqual(len(rep["holdout_pool_sha256"]), 64)

        # Deterministic re-run produces identical cluster sets, order, and digests.
        rep2 = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            pools["holdout_all_batches"],
            exposed_ids=(),
            sampler_seed="100001",
            signflip_seed="200002",
            expected_sampler_seed_sha256=exp_sampler,
            expected_signflip_seed_sha256=exp_signflip,
        )
        self.assertEqual(rep, rep2)

    def test_l2_full_size_75_cluster_sampling_l1_30_and_cross_repo_b0x_donors(self) -> None:
        pools = self.mod.build_synthetic_pools()
        exp_sampler, exp_signflip = self.mod.commitments_from_registration(TEST_REG_A2)
        rep = self.mod.verify_l2_full_size_sampling(
            pools["dev_funnel"],
            pools["holdout_batch2"],
            exposed_ids=(),
            sampler_seed="300003",
            signflip_seed="400004",
            expected_sampler_seed_sha256=exp_sampler,
            expected_signflip_seed_sha256=exp_signflip,
            arms=("A", "B0", "Mem-Min"),
        )
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["l1_count"], 30)
        self.assertEqual(rep["l1_clusters_sha256"], EXPECTED_A2_L1_SHA)
        self.assertEqual(rep["l1_clusters"][:3], EXPECTED_A2_L1_FIRST3)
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

    def test_multi_batch_exposure_filtering_pins_expected_draws_and_refuses_shortfall(self) -> None:
        pools = self.mod.build_synthetic_pools()
        combined = pools["holdout_all_batches"]
        g0_s, g0_f = self.mod.commitments_from_registration(TEST_REG_GATE0)
        a2_s, a2_f = self.mod.commitments_from_registration(TEST_REG_A2)
        a3_s, a3_f = self.mod.commitments_from_registration(TEST_REG_A3)

        # 1) Gate 0 draws 80 from combined (0 exposed) with pinned pilot/main outputs.
        g0 = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            combined,
            exposed_ids=(),
            sampler_seed="100001",
            signflip_seed="200002",
            expected_sampler_seed_sha256=g0_s,
            expected_signflip_seed_sha256=g0_f,
        )
        self.assertEqual(g0["pilot_clusters_sha256"], EXPECTED_GATE0_PILOT_SHA)
        self.assertEqual(g0["main_clusters_sha256"], EXPECTED_GATE0_MAIN_COMBINED_SHA)
        exposed_after_g0 = self.mod.sampler.collect_exposure_set(
            [{"cluster_id": cid} for cid in g0["main_clusters"]]
        )
        self.assertEqual(len(exposed_after_g0), 80)

        # 2) A-2 L2 draws 75 excluding Gate 0 -> pinned L1/L2 outputs and strictly zero overlap!
        l2_a2 = self.mod.verify_l2_full_size_sampling(
            pools["dev_funnel"],
            combined,
            exposed_ids=exposed_after_g0,
            sampler_seed="300003",
            signflip_seed="400004",
            expected_sampler_seed_sha256=a2_s,
            expected_signflip_seed_sha256=a2_f,
            arms=("A", "B0", "Mem-Min"),
        )
        self.assertEqual(l2_a2["l1_clusters_sha256"], EXPECTED_A2_L1_SHA)
        self.assertEqual(l2_a2["l2_clusters_sha256"], EXPECTED_A2_L2_COMBINED_SHA)
        self.assertEqual(l2_a2["l2_clusters"][:3], EXPECTED_A2_L2_COMBINED_FIRST3)
        self.assertTrue(set(g0["main_clusters"]).isdisjoint(set(l2_a2["l2_clusters"])))
        self.assertEqual(l2_a2["excluded_count"], 80)

        # 3) A-3 L2 draws 75 excluding Gate 0 + A-2 L2 -> pinned L1/L2 outputs and zero overlap!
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
            expected_sampler_seed_sha256=a3_s,
            expected_signflip_seed_sha256=a3_f,
            arms=("A", "B0", "B1", "C", "B0+C"),
        )
        self.assertEqual(l2_a3["l1_clusters_sha256"], EXPECTED_A3_L1_SHA)
        self.assertEqual(l2_a3["l1_clusters"][:3], EXPECTED_A3_L1_FIRST3)
        self.assertEqual(l2_a3["l2_clusters_sha256"], EXPECTED_A3_L2_COMBINED_SHA)
        self.assertEqual(l2_a3["l2_clusters"][:3], EXPECTED_A3_L2_COMBINED_FIRST3)
        self.assertTrue(set(exposed_after_a2).isdisjoint(set(l2_a3["l2_clusters"])))
        self.assertEqual(l2_a3["excluded_count"], 155)

        # 4) Gate 0 on combined pool with 20 exposed clusters excludes all 20.
        pre_exposed = list(combined[next(iter(combined))][:20])
        g0_with_exp = self.mod.verify_gate0_full_size_sampling(
            pools["dev_gate0"],
            combined,
            exposed_ids=pre_exposed,
            sampler_seed="100001",
            signflip_seed="200002",
            expected_sampler_seed_sha256=g0_s,
            expected_signflip_seed_sha256=g0_f,
        )
        self.assertEqual(g0_with_exp["excluded_count"], 20)
        self.assertTrue(set(pre_exposed).isdisjoint(set(g0_with_exp["main_clusters"])))

        # 5) Exposing 1 cluster from an exact 80-cluster Batch 1 pool MUST refuse fail-closed (19 < 20).
        one_exposed = [pools["holdout_batch1"][next(iter(pools["holdout_batch1"]))][0]]
        with self.assertRaises(self.mod.SyntheticSamplingError):
            self.mod.verify_gate0_full_size_sampling(
                pools["dev_gate0"],
                pools["holdout_batch1"],
                exposed_ids=one_exposed,
                sampler_seed="100001",
                signflip_seed="200002",
                expected_sampler_seed_sha256=g0_s,
                expected_signflip_seed_sha256=g0_f,
            )

    def test_am44_disjointness_repo_counts_and_duplicate_dev_ids_refused(self) -> None:
        pools = self.mod.build_synthetic_pools()
        dev_repos = list(pools["dev_gate0"].keys())
        holdout_repos = list(pools["holdout_batch1"].keys())
        g0_s, g0_f = self.mod.commitments_from_registration(TEST_REG_GATE0)
        a2_s, a2_f = self.mod.commitments_from_registration(TEST_REG_A2)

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
                expected_sampler_seed_sha256=g0_s,
                expected_signflip_seed_sha256=g0_f,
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
                expected_sampler_seed_sha256=g0_s,
                expected_signflip_seed_sha256=g0_f,
            )

        # 3) Duplicate cluster_id inside dev pool MUST raise SyntheticSamplingError (not raw SamplerError!).
        dup_dev = {k: list(v) for k, v in pools["dev_gate0"].items()}
        dup_dev[dev_repos[0]][1] = dup_dev[dev_repos[0]][0]
        with self.assertRaises(self.mod.SyntheticSamplingError):
            self.mod.verify_gate0_full_size_sampling(
                dup_dev,
                pools["holdout_batch1"],
                sampler_seed="100001",
                signflip_seed="200002",
                expected_sampler_seed_sha256=g0_s,
                expected_signflip_seed_sha256=g0_f,
            )
        dup_dev_l2 = {k: list(v) for k, v in pools["dev_funnel"].items()}
        first_fn_repo = next(iter(dup_dev_l2))
        dup_dev_l2[first_fn_repo][1] = dup_dev_l2[first_fn_repo][0]
        with self.assertRaises(self.mod.SyntheticSamplingError):
            self.mod.verify_l2_full_size_sampling(
                dup_dev_l2,
                pools["holdout_batch2"],
                sampler_seed="300003",
                signflip_seed="400004",
                expected_sampler_seed_sha256=a2_s,
                expected_signflip_seed_sha256=a2_f,
                arms=("A", "B0", "Mem-Min"),
            )

        # 4) Fewer than 2 dev repos for Gate 0 MUST be refused; fewer than 5 dev repos for L2 MUST be refused.
        one_dev = {dev_repos[0]: list(pools["dev_gate0"][dev_repos[0]]) + [f"extra-{i}" for i in range(15)]}
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "dev"):
            self.mod.verify_gate0_full_size_sampling(
                one_dev,
                pools["holdout_batch1"],
                sampler_seed="100001",
                signflip_seed="200002",
                expected_sampler_seed_sha256=g0_s,
                expected_signflip_seed_sha256=g0_f,
            )
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "dev"):
            self.mod.verify_l2_full_size_sampling(
                pools["dev_gate0"],  # only 2 dev repos; L1/L2 requires >= 5!
                pools["holdout_batch2"],
                sampler_seed="300003",
                signflip_seed="400004",
                expected_sampler_seed_sha256=a2_s,
                expected_signflip_seed_sha256=a2_f,
                arms=("A", "B0", "Mem-Min"),
            )

        # 5) Holdout repo count != 4 MUST be refused.
        three_holdout = {
            k: list(v) + [f"x-{k[-1]}-{i}" for i in range(10)]
            for k, v in list(pools["holdout_batch1"].items())[:3]
        }
        with self.assertRaisesRegex(self.mod.SyntheticSamplingError, "requires exactly 4"):
            self.mod.verify_gate0_full_size_sampling(
                pools["dev_gate0"],
                three_holdout,
                sampler_seed="100001",
                signflip_seed="200002",
                expected_sampler_seed_sha256=g0_s,
                expected_signflip_seed_sha256=g0_f,
            )

    def test_75_vs_76_quota_shortfall_and_registration_seed_commitment_mismatch(self) -> None:
        pools = self.mod.build_synthetic_pools()
        holdout_repos = list(pools["holdout_batch2"].keys())
        seeds = [str(700000 + i) for i in range(20)]
        stats = self.mod.verify_75_vs_76_quota_shortfall(holdout_repos, seeds)
        self.assertEqual(stats["pool76_passed"], 20)
        self.assertEqual(stats["pool76_failed"], 0)
        self.assertEqual(stats["pool75_passed"], 3)
        self.assertEqual(stats["pool75_failed"], 17)
        self.assertEqual(
            stats["pool75_failed_seeds"],
            [
                "700001", "700002", "700003", "700004", "700005", "700006",
                "700007", "700008", "700009", "700010", "700011", "700012",
                "700013", "700014", "700015", "700017", "700018",
            ],
        )

        # Malformed registration mappings and bad/missing registration files MUST raise SyntheticSamplingError.
        for bad_reg in (
            {},
            {"sampler_commitment": "not-a-dict", "signflip_seed_sha256": "a" * 64},
            {"sampler_commitment": {"seed_sha256": "A" * 64}, "signflip_seed_sha256": "a" * 64},
            {"sampler_commitment": {"seed_sha256": "a" * 64}, "signflip_seed_sha256": "short"},
        ):
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.commitments_from_registration(bad_reg)

        # Load commitments from a registration JSON file and verify mismatches fail closed
        # in BOTH verify_gate0_full_size_sampling and verify_l2_full_size_sampling!
        with tempfile.TemporaryDirectory(prefix="rsia-lc02b-reg-") as td:
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.commitments_from_registration_file(Path(td) / "missing.json")
            bad_json = Path(td) / "bad.json"
            bad_json.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.commitments_from_registration_file(bad_json)

            reg_path = Path(td) / "registration.json"
            reg_path.write_text(json.dumps(TEST_REG_GATE0), encoding="utf-8")
            exp_s, exp_f = self.mod.commitments_from_registration_file(reg_path)
            self.assertEqual(exp_s, TEST_REG_GATE0["sampler_commitment"]["seed_sha256"])
            self.assertEqual(exp_f, TEST_REG_GATE0["signflip_seed_sha256"])

            # Wrong sampler commitment in registration -> Gate 0 MUST reject!
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.verify_gate0_full_size_sampling(
                    pools["dev_gate0"],
                    pools["holdout_all_batches"],
                    sampler_seed="100001",
                    signflip_seed="200002",
                    expected_sampler_seed_sha256="0" * 64,
                    expected_signflip_seed_sha256=exp_f,
                )

            # Wrong signflip commitment in registration -> Gate 0 MUST reject!
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.verify_gate0_full_size_sampling(
                    pools["dev_gate0"],
                    pools["holdout_all_batches"],
                    sampler_seed="100001",
                    signflip_seed="200002",
                    expected_sampler_seed_sha256=exp_s,
                    expected_signflip_seed_sha256="f" * 64,
                )

            # Wrong commitment in registration -> L2 MUST reject!
            a2_s, a2_f = self.mod.commitments_from_registration(TEST_REG_A2)
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.verify_l2_full_size_sampling(
                    pools["dev_funnel"],
                    pools["holdout_batch2"],
                    sampler_seed="300003",
                    signflip_seed="400004",
                    expected_sampler_seed_sha256="0" * 64,
                    expected_signflip_seed_sha256=a2_f,
                    arms=("A", "B0", "Mem-Min"),
                )
            with self.assertRaises(self.mod.SyntheticSamplingError):
                self.mod.verify_l2_full_size_sampling(
                    pools["dev_funnel"],
                    pools["holdout_batch2"],
                    sampler_seed="300003",
                    signflip_seed="400004",
                    expected_sampler_seed_sha256=a2_s,
                    expected_signflip_seed_sha256="f" * 64,
                    arms=("A", "B0", "Mem-Min"),
                )

    def test_full_lc02b_sampling_suite_passes_end_to_end(self) -> None:
        report = self.mod.run_lc02b_sampling_suite()
        self.assertTrue(report["ok"])
        self.assertTrue(report["golden_verified"])
        self.assertEqual(report["gate0"]["pilot_clusters_sha256"], EXPECTED_GATE0_PILOT_SHA)
        self.assertEqual(report["gate0"]["main_count"], 80)
        self.assertEqual(report["gate0"]["main_clusters_sha256"], EXPECTED_GATE0_MAIN_COMBINED_SHA)
        self.assertEqual(report["l2_a2"]["l1_clusters_sha256"], EXPECTED_A2_L1_SHA)
        self.assertEqual(report["l2_a2"]["l2_count"], 75)
        self.assertEqual(report["l2_a2"]["l2_clusters_sha256"], EXPECTED_A2_L2_COMBINED_SHA)
        self.assertEqual(report["l2_a3"]["l1_clusters_sha256"], EXPECTED_A3_L1_SHA)
        self.assertEqual(report["l2_a3"]["l2_count"], 75)
        self.assertEqual(report["l2_a3"]["l2_clusters_sha256"], EXPECTED_A3_L2_COMBINED_SHA)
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
