#!/usr/bin/env python3
"""Check all workspace members have publish=[] via cargo metadata and scan Phase-2 additions against governance/orchestrator-denylist.txt (plan2:A1-04, plan2:AM-10, plan2:D-37)."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tomllib
from typing import Any, Mapping, Sequence

DEFAULT_DENYLIST_REL = Path("governance/orchestrator-denylist.txt")
REQUIRED_WORKSPACE_MEMBERS = ("rsia-checkpoint",)
DENYLIST_SCOPE_DIRS = (
    Path("crates/rsia-checkpoint"),
    Path("crates/evo-bridge"),
)
DENYLIST_MIGRATIONS_DIR = Path("crates/evo-storage/migrations")
DENYLIST_MIGRATION_GLOBS = ("0009_*.sql", "0010_*.sql")


def _strict_json_object_pairs_hook(pairs: Sequence[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = value
    return obj


def _is_executable_file(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and os.access(path, os.X_OK)


def find_cargo_binary(repo_root: Path | None = None) -> str | None:
    """Locate a usable cargo executable via PATH, ~/.cargo/bin, or rustup toolchains."""
    found = shutil.which("cargo")
    if found:
        return found
    home = Path.home()
    direct = home / ".cargo" / "bin" / "cargo"
    if _is_executable_file(direct):
        return str(direct)
    toolchains_dir = home / ".rustup" / "toolchains"
    if toolchains_dir.is_dir():
        preferred_channel: str | None = None
        if repo_root is not None:
            tc_toml = repo_root / "rust-toolchain.toml"
            if tc_toml.is_file():
                try:
                    parsed = tomllib.loads(tc_toml.read_text(encoding="utf-8"))
                    ch = parsed.get("toolchain", {}).get("channel")
                    if isinstance(ch, str) and ch.strip():
                        preferred_channel = ch.strip()
                except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
                    preferred_channel = None
        candidates = sorted(toolchains_dir.iterdir(), key=lambda p: p.name)
        if preferred_channel is not None:
            candidates.sort(key=lambda p: (0 if p.name.startswith(preferred_channel) else 1, p.name))
        for tc in candidates:
            cand = tc / "bin" / "cargo"
            if _is_executable_file(cand):
                return str(cand)
    return None


def validate_workspace_publish_metadata(
    metadata: Mapping[str, Any],
    *,
    required_members: Sequence[str] = REQUIRED_WORKSPACE_MEMBERS,
) -> dict[str, Any]:
    """Verify every workspace member in `cargo metadata --no-deps --format-version 1` has `publish == []`."""
    errors: list[str] = []
    if not isinstance(metadata, Mapping):
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": ["cargo metadata root must be a JSON object"],
        }

    raw_members = metadata.get("workspace_members")
    raw_packages = metadata.get("packages")
    if not isinstance(raw_members, list) or len(raw_members) == 0:
        errors.append("cargo metadata workspace_members must be a non-empty list")
        raw_members = []
    elif any(type(mid) is not str or not mid for mid in raw_members):
        errors.append("cargo metadata workspace_members must contain non-empty strings")

    if not isinstance(raw_packages, list) or len(raw_packages) == 0:
        errors.append("cargo metadata packages must be a non-empty list")
        raw_packages = []

    pkg_by_id: dict[str, Mapping[str, Any]] = {}
    for idx, pkg in enumerate(raw_packages):
        if not isinstance(pkg, Mapping):
            errors.append(f"cargo metadata packages[{idx}] must be an object")
            continue
        pid = pkg.get("id")
        if type(pid) is not str or not pid:
            errors.append(f"cargo metadata packages[{idx}] missing string id")
            continue
        if pid in pkg_by_id:
            errors.append(f"cargo metadata duplicate package id: {pid!r}")
            continue
        pkg_by_id[pid] = pkg

    checked_ids: list[str] = []
    seen_ids: set[str] = set()
    for mid in raw_members:
        if type(mid) is not str or not mid:
            continue
        if mid not in pkg_by_id:
            errors.append(f"workspace member id missing from packages: {mid!r}")
            continue
        if mid not in seen_ids:
            seen_ids.add(mid)
            checked_ids.append(mid)

    # Also verify any extra package returned under --no-deps so nothing slips past.
    for pid in pkg_by_id:
        if pid not in seen_ids:
            errors.append(f"unexpected non-member package in --no-deps metadata: {pid!r}")

    checked_names: list[str] = []
    for pid in checked_ids:
        pkg = pkg_by_id[pid]
        name = pkg.get("name")
        if type(name) is not str or not name:
            errors.append(f"workspace member {pid!r} missing string name")
            continue
        checked_names.append(name)
        publish = pkg.get("publish")
        manifest = pkg.get("manifest_path", "<unknown>")
        if type(publish) is not list or len(publish) != 0:
            errors.append(
                f"workspace member {name!r} ({manifest}) must have publish == [] (unpublished), "
                f"got publish={publish!r}"
            )

    checked_name_set = set(checked_names)
    for req in required_members:
        if req not in checked_name_set:
            errors.append(f"required workspace member {req!r} missing from cargo metadata")

    return {
        "ok": len(errors) == 0,
        "checked_members": sorted(checked_names),
        "member_count": len(checked_names),
        "errors": errors,
    }


def check_workspace_publish(
    repo_root: Path,
    *,
    cargo_bin: str | None = None,
    required_members: Sequence[str] = REQUIRED_WORKSPACE_MEMBERS,
    use_locked: bool = True,
    timeout_secs: float = 60.0,
) -> dict[str, Any]:
    """Run `cargo metadata --no-deps --format-version 1` and verify all workspace members have `publish == []`."""
    root = Path(repo_root).resolve()
    manifest_path = root / "Cargo.toml"
    try:
        mst = os.lstat(manifest_path)
    except OSError as exc:
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": [f"Cargo.toml missing or unreadable at {manifest_path}: {exc}"],
        }
    if stat.S_ISLNK(mst.st_mode) or not stat.S_ISREG(mst.st_mode):
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": [f"Cargo.toml must be a regular non-symlink file: {manifest_path}"],
        }

    cargo_exe = cargo_bin if cargo_bin is not None else find_cargo_binary(root)
    if not cargo_exe:
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": ["cargo binary not found; cannot run cargo metadata --no-deps --format-version 1"],
        }

    cmd = [cargo_exe, "metadata", "--no-deps", "--format-version", "1"]
    if use_locked:
        cmd.append("--locked")
    cmd.extend(["--manifest-path", str(manifest_path)])

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(root),
            capture_output=True,
            text=True,
            timeout=float(timeout_secs),
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": [f"failed to execute cargo metadata: {exc}"],
        }

    if proc.returncode != 0:
        err_tail = (proc.stderr or proc.stdout).strip()[:400]
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": [f"cargo metadata exited {proc.returncode}: {err_tail}"],
        }

    try:
        parsed = json.loads(proc.stdout, object_pairs_hook=_strict_json_object_pairs_hook)
    except ValueError as exc:
        return {
            "ok": False,
            "checked_members": [],
            "member_count": 0,
            "errors": [f"invalid JSON from cargo metadata: {exc}"],
        }

    return validate_workspace_publish_metadata(parsed, required_members=required_members)


def load_denylist(denylist_path: Path) -> list[str]:
    """Load non-comment denylist terms from governance/orchestrator-denylist.txt fail-closed."""
    try:
        st = os.lstat(denylist_path)
    except OSError as exc:
        raise ValueError(f"denylist file missing or unreadable: {denylist_path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ValueError(f"denylist file must be a regular non-symlink file: {denylist_path}")
    raw = denylist_path.read_bytes()
    if b"\r" in raw:
        raise ValueError(f"denylist file must use LF line endings: {denylist_path}")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"denylist file is not valid UTF-8: {denylist_path}: {exc}") from exc

    terms: list[str] = []
    seen_lower: set[str] = set()
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        lowered = stripped.lower()
        if lowered in seen_lower:
            raise ValueError(
                f"duplicate case-insensitive denylist term {stripped!r} at {denylist_path}:{lineno}"
            )
        seen_lower.add(lowered)
        terms.append(stripped)
    if not terms:
        raise ValueError(f"denylist file contains zero active terms: {denylist_path}")
    return terms


def compile_denylist_pattern(term: str) -> re.Pattern[str]:
    """Compile case-insensitive word-boundary regex for one denylist term (plan2:A1-04)."""
    if not term:
        raise ValueError("denylist term must be non-empty")
    escaped = re.escape(term)
    left = r"(?<![A-Za-z0-9])" if term[0].isalnum() else r"(?<![A-Za-z0-9_/-])"
    if term.endswith("/"):
        right = ""
    elif term[-1].isalnum():
        right = r"(?![A-Za-z0-9])"
    else:
        right = r"(?![A-Za-z0-9_-])"
    return re.compile(left + escaped + right, re.IGNORECASE)


def _collect_denylist_scope_files(repo_root: Path) -> tuple[list[Path], list[str]]:
    files: list[Path] = []
    errors: list[str] = []
    seen: set[Path] = set()

    for rel_dir in DENYLIST_SCOPE_DIRS:
        scope_dir = repo_root / rel_dir
        try:
            st = os.lstat(scope_dir)
        except OSError as exc:
            errors.append(f"required denylist scan directory missing: {rel_dir}: {exc}")
            continue
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            errors.append(f"denylist scan scope must be a real non-symlink directory: {rel_dir}")
            continue
        dir_count = 0
        for cur_root_str, dirnames, filenames in os.walk(scope_dir, followlinks=False):
            cur_root = Path(cur_root_str)
            dirnames.sort()
            filenames.sort()
            for dname in list(dirnames):
                dpath = cur_root / dname
                try:
                    dst = os.lstat(dpath)
                except OSError as exc:
                    errors.append(f"cannot stat directory in scan scope {dpath}: {exc}")
                    continue
                if stat.S_ISLNK(dst.st_mode):
                    errors.append(f"symlink forbidden in denylist scan scope: {dpath.relative_to(repo_root)}")
                    dirnames.remove(dname)
            for fname in filenames:
                fpath = cur_root / fname
                try:
                    fst = os.lstat(fpath)
                except OSError as exc:
                    errors.append(f"cannot stat file in scan scope {fpath}: {exc}")
                    continue
                if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                    errors.append(
                        f"symlink or non-regular file forbidden in denylist scan scope: "
                        f"{fpath.relative_to(repo_root)}"
                    )
                    continue
                if fpath not in seen:
                    seen.add(fpath)
                    files.append(fpath)
                    dir_count += 1
        if dir_count == 0:
            errors.append(f"required denylist scan directory contains zero files: {rel_dir}")

    mig_dir = repo_root / DENYLIST_MIGRATIONS_DIR
    try:
        mst = os.lstat(mig_dir)
    except OSError as exc:
        errors.append(f"required migrations directory missing: {DENYLIST_MIGRATIONS_DIR}: {exc}")
        return sorted(files), errors
    if stat.S_ISLNK(mst.st_mode) or not stat.S_ISDIR(mst.st_mode):
        errors.append(
            f"migrations directory must be a real non-symlink directory: {DENYLIST_MIGRATIONS_DIR}"
        )
        return sorted(files), errors

    for pattern in DENYLIST_MIGRATION_GLOBS:
        matches = sorted(mig_dir.glob(pattern))
        if not matches:
            errors.append(
                f"required migration glob matched zero files: {DENYLIST_MIGRATIONS_DIR / pattern}"
            )
            continue
        for mpath in matches:
            try:
                fst = os.lstat(mpath)
            except OSError as exc:
                errors.append(f"cannot stat migration file {mpath}: {exc}")
                continue
            if stat.S_ISLNK(fst.st_mode) or not stat.S_ISREG(fst.st_mode):
                errors.append(
                    f"symlink or non-regular migration file forbidden: {mpath.relative_to(repo_root)}"
                )
                continue
            if mpath not in seen:
                seen.add(mpath)
                files.append(mpath)

    return sorted(files), errors


def check_orchestrator_denylist(
    repo_root: Path,
    *,
    denylist_rel: Path = DEFAULT_DENYLIST_REL,
) -> dict[str, Any]:
    """Scan Phase-2 additions against governance/orchestrator-denylist.txt (plan2:A1-04, plan2:D-37)."""
    root = Path(repo_root).resolve()
    denylist_path = root / denylist_rel
    try:
        terms = load_denylist(denylist_path)
        compiled = [(term, compile_denylist_pattern(term)) for term in terms]
    except ValueError as exc:
        return {
            "ok": False,
            "term_count": 0,
            "scanned_file_count": 0,
            "hits": [],
            "errors": [str(exc)],
        }

    files, errors = _collect_denylist_scope_files(root)
    hits: list[dict[str, Any]] = []

    for fpath in files:
        rel_posix = fpath.relative_to(root).as_posix()
        for term, pat in compiled:
            if pat.search(rel_posix):
                hits.append(
                    {
                        "path": rel_posix,
                        "line": 0,
                        "term": term,
                        "snippet": rel_posix,
                    }
                )
        try:
            raw = fpath.read_bytes()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"cannot read UTF-8 source file {rel_posix}: {exc}")
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for term, pat in compiled:
                if pat.search(line):
                    hits.append(
                        {
                            "path": rel_posix,
                            "line": lineno,
                            "term": term,
                            "snippet": line.strip()[:160],
                        }
                    )

    for hit in hits:
        errors.append(
            f"forbidden orchestrator identifier {hit['term']!r} at "
            f"{hit['path']}:{hit['line']}: {hit['snippet']}"
        )

    return {
        "ok": len(errors) == 0,
        "term_count": len(terms),
        "scanned_file_count": len(files),
        "hits": hits,
        "errors": errors,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Repository root directory.",
    )
    parser.add_argument(
        "--check-publish",
        action="store_true",
        help="Run workspace publish == [] check via cargo metadata --no-deps --format-version 1.",
    )
    parser.add_argument(
        "--check-denylist",
        action="store_true",
        help="Run governance/orchestrator-denylist.txt scan across Phase-2 addition scopes.",
    )
    parser.add_argument(
        "--no-locked",
        action="store_true",
        help="Omit --locked when invoking cargo metadata (for lockless synthetic test workspaces).",
    )
    parser.add_argument(
        "--cargo",
        type=str,
        default=None,
        help="Explicit path to cargo executable.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON summary.",
    )
    args = parser.parse_args(argv)
    run_publish = args.check_publish or (not args.check_publish and not args.check_denylist)
    run_denylist = args.check_denylist or (not args.check_publish and not args.check_denylist)

    report: dict[str, Any] = {"ok": True}
    all_errors: list[str] = []

    if run_publish:
        pub_res = check_workspace_publish(
            args.repo_root,
            cargo_bin=args.cargo,
            use_locked=not args.no_locked,
        )
        report["publish"] = pub_res
        if not pub_res["ok"]:
            report["ok"] = False
            all_errors.extend(pub_res["errors"])

    if run_denylist:
        deny_res = check_orchestrator_denylist(args.repo_root)
        report["denylist"] = deny_res
        if not deny_res["ok"]:
            report["ok"] = False
            all_errors.extend(deny_res["errors"])

    if args.json:
        print(json.dumps(report, sort_keys=True))
    else:
        if report["ok"]:
            if run_publish:
                pub = report["publish"]
                print(
                    f"WORKSPACE_PUBLISH_OK members={pub['member_count']} "
                    f"checked={','.join(pub['checked_members'])}"
                )
            if run_denylist:
                den = report["denylist"]
                print(
                    f"ORCHESTRATOR_DENYLIST_OK files={den['scanned_file_count']} "
                    f"terms={den['term_count']} hits=0"
                )
        else:
            for err in all_errors:
                print(f"A1_04_CHECK_FAIL: {err}", file=sys.stderr)
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
