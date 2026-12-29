"""Checks that eval/runner/contract/ files match the n9 evidence pack byte for byte.

Covers plan2:D-80, plan2:D-85, plan2:D-103, plan2:D-105, plan2:D-115,
plan2:D-116, plan2:D-121, plan2:AM-44, plan2:RV-98, plan2:RV-99, plan2:RV-101,
plan2:RV-104, and precondition of plan2:LC-02a.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
NORMS_PACK = "docs/phase2/norms/n9-evidence-interfaces"
CONTRACT_PREFIX = "eval/runner/contract/"


def registered_contract_entries(repo_root: Path) -> list[dict[str, object]]:
    """Return freeze.json items whose target_path lives under eval/runner/contract/."""
    freeze_path = repo_root / NORMS_PACK / "freeze.json"
    freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
    return [
        item
        for item in freeze["items"]
        if isinstance(item.get("target_path"), str)
        and item["target_path"].startswith(CONTRACT_PREFIX)
    ]


def verify_contract_directory(repo_root: Path) -> list[str]:
    """Return defects if eval/runner/contract/ differs from the n9 evidence pack."""
    defects: list[str] = []
    entries = registered_contract_entries(repo_root)
    if not entries:
        return ["no registered contract entries found in freeze.json"]

    contract_dir = repo_root / "eval" / "runner" / "contract"
    if not contract_dir.is_dir():
        return [f"missing contract directory: {CONTRACT_PREFIX}"]

    expected_targets: set[str] = set()
    for entry in entries:
        target_rel = str(entry["target_path"])
        source_rel = str(entry["path"])
        pinned_sha = str(entry["sha256"])
        expected_targets.add(target_rel)

        source_path = repo_root / NORMS_PACK / source_rel
        target_path = repo_root / target_rel
        if not source_path.is_file():
            defects.append(f"missing source file: {source_rel}")
            continue
        if target_path.is_symlink() or not target_path.is_file():
            defects.append(f"missing contract file: {target_rel}")
            continue

        source_bytes = source_path.read_bytes()
        target_bytes = target_path.read_bytes()
        if target_bytes != source_bytes:
            defects.append(f"byte mismatch for {target_rel}")
        actual_sha = hashlib.sha256(target_bytes).hexdigest()
        if actual_sha != pinned_sha:
            defects.append(f"sha256 mismatch for {target_rel}: {actual_sha} != {pinned_sha}")

    actual_files = {
        path.relative_to(repo_root).as_posix()
        for path in contract_dir.rglob("*")
        if not path.is_dir()
    }
    for stray in sorted(actual_files - expected_targets):
        defects.append(f"unexpected file in contract directory: {stray}")
    return defects


class RunnerContractTests(unittest.TestCase):
    def _stage_tree(self) -> Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        shutil.copytree(ROOT / NORMS_PACK, root / NORMS_PACK)
        if (ROOT / "eval" / "runner" / "contract").is_dir():
            shutil.copytree(
                ROOT / "eval" / "runner" / "contract",
                root / "eval" / "runner" / "contract",
            )
        return root

    def test_contract_files_match_n9_pack_byte_for_byte(self) -> None:
        entries = registered_contract_entries(ROOT)
        names = sorted(Path(str(item["target_path"])).name for item in entries)
        self.assertEqual(
            names,
            [
                "metering-proxy.dispositions.json",
                "pool-verify.contract.json",
                "shared-host-config.json",
            ],
        )
        self.assertEqual(verify_contract_directory(ROOT), [])

    def test_rejects_missing_contract_file(self) -> None:
        root = self._stage_tree()
        target = root / "eval" / "runner" / "contract" / "pool-verify.contract.json"
        if target.exists():
            target.unlink()
        defects = verify_contract_directory(root)
        self.assertTrue(defects)
        self.assertTrue(any("missing" in d for d in defects), defects)

    def test_rejects_modified_contract_bytes(self) -> None:
        root = self._stage_tree()
        target = root / "eval" / "runner" / "contract" / "shared-host-config.json"
        if not target.exists():
            self.fail(f"contract file missing before mutation test: {target}")
        target.write_bytes(target.read_bytes() + b"\n")
        defects = verify_contract_directory(root)
        self.assertTrue(any("byte mismatch" in d for d in defects), defects)
        self.assertTrue(any("sha256 mismatch" in d for d in defects), defects)

    def test_rejects_unexpected_extra_file(self) -> None:
        root = self._stage_tree()
        contract_dir = root / "eval" / "runner" / "contract"
        if not contract_dir.is_dir():
            self.fail("contract directory missing before stray-file test")
        (contract_dir / "extra.json").write_bytes(b"{}\n")
        defects = verify_contract_directory(root)
        self.assertTrue(any("unexpected file" in d for d in defects), defects)

    def test_rejects_source_hash_drift_against_freeze(self) -> None:
        root = self._stage_tree()
        freeze_path = root / NORMS_PACK / "freeze.json"
        freeze = json.loads(freeze_path.read_text(encoding="utf-8"))
        for item in freeze["items"]:
            if item.get("target_path") == "eval/runner/contract/metering-proxy.dispositions.json":
                item["sha256"] = "0" * 64
        freeze_path.write_text(json.dumps(freeze, indent=2) + "\n", encoding="utf-8")
        defects = verify_contract_directory(root)
        self.assertTrue(any("sha256 mismatch" in d for d in defects), defects)


if __name__ == "__main__":
    unittest.main()
