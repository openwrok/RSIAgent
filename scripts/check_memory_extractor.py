#!/usr/bin/env python3
"""Run governance/memory-extractor.toml over the signal vectors (plan2:D-64).

The Rust normalizer is hand written and tested against the same vectors, so a
rule that disagrees with the code shows up on one side or the other.
"""
from __future__ import annotations

import argparse
import datetime
import json
import re
import string
import sys
import tomllib
import unicodedata
from pathlib import Path

RULES = "governance/memory-extractor.toml"
UPSTREAM_SOURCES = "governance/upstream-sources.toml"
UPSTREAM_SOURCE_KEYS = {
    "name",
    "repository",
    "commit",
    "commit_date",
    "first_public_commit",
    "license",
    "license_file",
    "license_blob",
    "license_sha256",
    "notice_file",
    "code_copied",
    "used_in",
    "anchor",
    "mechanism",
}
UPSTREAM_MECHANISM_KEYS = {"name", "paths", "taken", "differs"}
UPSTREAM_PATH_KEYS = {"path", "blob"}
UPSTREAM_ALLOWED_LICENSES = {
    "Apache-2.0",
    "MIT",
    "MIT OR Apache-2.0",
    "Apache-2.0 OR MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
}
PINNED_UPSTREAM_SOURCES: dict[str, dict[str, object]] = {
    "Hy-Memory": {
        "repository": "https://github.com/Tencent-Hunyuan/Hy-Memory",
        "commit": "adee09a832e0791b1d1e1631cf8393af2186721a",
        "commit_date": "2026-12-24",
        "first_public_commit": "fba347ad8d04eefbc51a466fa4cbd7d4e1936109",
        "license": "Apache-2.0",
        "license_file": "LICENSE",
        "license_blob": "fbcfb3ce24c5eed11aebe84a37f4480bb9834c4e",
        "license_sha256": "cb0bf7a8bfb3d8ad32ef3f4223820ca977fa78b78828459ec30af335fb2b60dd",
        "notice_file": "",
        "code_copied": False,
        "used_in": ["crates/evo-storage/migrations/", "crates/evo-storage/src/memory/"],
        "anchor": "plan2:AM-18",
        "mechanisms": {
            "fact records": [
                ("hy_memory/coding/repository_schema.py", "76321ae7308dac9bb50c6b53e6e2d31134d270ab"),
                ("hy_memory/coding/fact_reconciler.py", "7bf9ef905336e0503a9925916f89c4f316ad7335"),
                ("hy_memory/coding/extractor.py", "db168e00880c171a7745f56aa36507f56157ed40"),
            ],
            "code version chain": [
                ("hy_memory/coding/chain_repository.py", "89ba5ac009e27020888b92c2258ac0e4708adcd2"),
                ("hy_memory/coding/chain_store.py", "5a57d9c3ec26faeba9b0b7924fb5673d96b66574"),
            ],
            "extraction input": [
                ("hy_memory/coding/preproc.py", "260bd714099bd6dc8205c457f5fcc0d3c1977ecd"),
            ],
            "word matching": [
                ("hy_memory/coding/lexical.py", "9a77d84e7a0e318702e42b3335cfe0ea9120a12e"),
                ("hy_memory/pipelines/_retrieval/bm25.py", "9d08ba9bede00848c398acafe4340551cab15acc"),
            ],
        },
    },
}
HEX40 = re.compile(r"^[0-9a-f]{40}\Z")
HEX64 = re.compile(r"^[0-9a-f]{64}\Z")
PLAN2_ANCHOR = re.compile(r"^plan2:[A-Z][A-Z0-9]*-[0-9]+\Z")
HTTPS_REPO_URL = re.compile(r"^https://[A-Za-z0-9.-]+/[A-Za-z0-9._/-]+\Z")
VECTORS = (
    "docs/phase2/norms/n5-memory-manage-ops/vectors/signal-normalization.json",
    "crates/evo-storage/tests/vectors/memory-signal-boundaries.json",
)
TEST_ADMIT_POLICY_FEATURE = "test-admit-policy"
FORBIDDEN_PROD_SYMBOLS = re.compile(
    r"\b(?:"
    r"AdmitPolicy|"
    r"extract_with_policy|"
    r"admit_line_with_policy|"
    r"admit_qualifier_with_policy|"
    r"admit_command_with_policy|"
    r"admit_path_with_policy|"
    r"admit_patch_section_with_policy"
    r")\b"
)
FORBIDDEN_PROD_EXTRACT = re.compile(
    r"(?:"
    r"::\s*extract\b"
    r"|(?<![.\w])extract\s*\("
    r"|\bcandidates\s*::\s*\{[^}]*\bextract\b"
    r")"
)
POLICY_FIELD_INIT = re.compile(
    r"\b(?P<field>reject_locators|reject_instructions)\s*:\s*(?P<rhs>[^,}\n;]+)"
)
POLICY_FIELD_MUTATION = re.compile(
    r"(?:\.(?:reject_locators|reject_instructions)\s*(?:[&|^]=|=(?!=))"
    r"|&\s*mut\s+[^;,\n]*\.(?:reject_locators|reject_instructions)\b"
    r"|\blet\s+mut\s+[A-Za-z_][A-Za-z0-9_]*\s*(?::\s*AdmitPolicy\s*)?=\s*AdmitPolicy::STRICT\b)"
)
PUB_POLICY_DECL = re.compile(
    r"\bpub\s+(?:struct\s+AdmitPolicy\b|fn\s+(?:extract|extract_with_policy|admit_[a-z_]+_with_policy)\b)"
)
TEST_EXTRACTION_PERMIT_FEATURE = "test-extraction-permit"
EXTRACTION_PERMIT_FILE = "crates/evo-core/src/extraction_permit.rs"
EXTRACTION_PERMIT_BYPASS = "test_only_bypass_kill_switch"

# The syntax Rust `regex` and Python `re` read alike; anything else is refused.
_PUNCTUATION = "".join("\\" + c for c in string.punctuation if c not in "<>")
_ESCAPE = rf"\\(?:x[0-9A-Fa-f]{{2}}|[nrt{_PUNCTUATION}])"
_MEMBER = rf"(?:{_ESCAPE}|[^\\\[\]&~\-])"
_CLASS = rf"\[\^?(?:{_MEMBER}(?:-{_MEMBER})?|\\-)+\]"
_ATOM = rf"(?:{_CLASS}|{_ESCAPE}|\\b|\(\?:|\((?![?*+{{])|[)|^$]|[^\\\[\]().|^$*+?{{}}])"
_QUANTIFIER = r"(?:[*+?]|\{[0-9]+(?:,[0-9]*)?\})"
_PORTABLE = re.compile(rf"(?:{_ATOM}{_QUANTIFIER}?)*")


def portable(pattern: str) -> re.Pattern[str]:
    if not _PORTABLE.fullmatch(pattern):
        raise ValueError(f"not portable regex syntax: {pattern!r}")
    return re.compile(pattern, re.ASCII)


def _apply(rule: dict, text: str) -> str:
    pattern = portable(rule["pattern"])
    template = rule["replacement"]
    keep = rule.get("keep_previous", False)
    out, done, search = [], 0, 0
    while search <= len(text) and (match := pattern.search(text, search)):
        start = match.end(1) if keep else match.start()
        if start < done or match.end() == start:
            search = match.start() + 1
            continue
        # A previous character already consumed is not put back a second time.
        previous = match.group(1) if keep and start > done else ""
        out.append(text[done : start - len(previous)])
        out.append(template.replace("${1}", previous))
        done = match.end()
        # The next fragment may use the last consumed character as its previous one.
        search = done - 1 if keep else done
    out.append(text[done:])
    return "".join(out)


def _is_paired(rule: dict, value: str) -> bool:
    return all(value.count(q) % 2 == 0 for q in rule.get("paired_quotes", [])) and all(
        value.count(left) == value.count(right)
        for left, right in rule.get("paired_brackets", [])
    )


def _strip_prefixes(rules: list[dict], text: str) -> str:
    while True:
        for rule in rules:
            match = portable(rule["pattern"]).search(text)
            if match and (not match.groups() or _is_paired(rule, match.group(1))):
                text = text[match.end():]
                break
        else:
            return text


def normalize(rules: dict, kind: str, raw: str) -> str | None:
    steps = rules["normalization"]
    text = unicodedata.normalize("NFC", raw)
    for rule in steps["clean"]:
        text = _apply(rule, text)
    if kind == "path":
        text = portable(steps["path"]["strip"]).sub("", text)
        if any(portable(p).search(text) for p in steps["path"]["reject"]):
            return None
    else:
        if kind == "command":
            text = _strip_prefixes(steps["command_prefix"], text)
        elif kind != "error":
            raise ValueError(f"unknown vector kind: {kind}")
        for rule in steps["volatile"]:
            text = _apply(rule, text)
        if kind == "error":
            for rule in steps["error_line"]:
                text = _apply(rule, text)
    limit = rules["limits"][
        "qualifier_max_bytes" if kind == "error" else "subject_max_bytes"
    ]
    return text.encode()[:limit].decode(errors="ignore") or None


def _strip_rust_comments(source: str) -> str:
    """Strip Rust // and nested /* */ comments while preserving string literals."""
    out: list[str] = []
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        # Line comment
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        # Nested block comment
        if ch == "/" and i + 1 < n and source[i + 1] == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            continue
        # Raw string literal: r#"..."# / br#"..."#
        if ch in ("r", "b") and i + 1 < n:
            j = i + 1
            if ch == "b" and j < n and source[j] == "r":
                j += 1
            elif ch == "b":
                j = -1
            if j != -1:
                hashes = 0
                while j < n and source[j] == "#":
                    hashes += 1
                    j += 1
                if j < n and source[j] == '"':
                    end_marker = '"' + "#" * hashes
                    close = source.find(end_marker, j + 1)
                    if close == -1:
                        out.append(source[i:])
                        break
                    end = close + len(end_marker)
                    out.append(source[i:end])
                    i = end
                    continue
        # Standard double-quoted string literal
        if ch == '"':
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(source[i])
                    i += 1
                elif c == '"':
                    break
            continue
        # Char literal (avoid confusing lifetimes like `'a` with `'/'`)
        if ch == "'" and i + 2 < n:
            if source[i + 1] == "\\" and i + 3 < n:
                end = source.find("'", i + 2)
                if end != -1 and end - i <= 10:
                    out.append(source[i : end + 1])
                    i = end + 1
                    continue
            elif source[i + 2] == "'":
                out.append(source[i : i + 3])
                i += 3
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_cfg_test_items(code: str) -> str:
    """Remove `#[cfg(test)]` modules/functions from comment-stripped Rust code."""
    marker = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
    out: list[str] = []
    pos = 0
    n = len(code)
    while match := marker.search(code, pos):
        out.append(code[pos : match.start()])
        i = match.end()
        # Advance past attributes and item header to `{` or `;`.
        while i < n and code[i] not in "{;":
            i += 1
        if i >= n:
            pos = n
            break
        if code[i] == ";":
            pos = i + 1
            continue
        depth = 0
        while i < n:
            c = code[i]
            if c == '"':
                i += 1
                while i < n:
                    if code[i] == "\\" and i + 1 < n:
                        i += 2
                    elif code[i] == '"':
                        i += 1
                        break
                    else:
                        i += 1
                continue
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    i += 1
                    break
            i += 1
        pos = i
    out.append(code[pos:])
    return "".join(out)


def _check_dependency_table(rel: str, section: str, deps: dict, failures: list[str]) -> None:
    if not isinstance(deps, dict):
        return
    for dep_name, spec in deps.items():
        if not isinstance(spec, dict):
            continue
        features = spec.get("features")
        if isinstance(features, list) and any(
            isinstance(f, str) and TEST_ADMIT_POLICY_FEATURE in f for f in features
        ):
            failures.append(
                f"{rel}: [{section}] dependency {dep_name!r} enables {TEST_ADMIT_POLICY_FEATURE!r}"
            )


def _production_rs_files(root: Path) -> list[Path]:
    root_resolved = root.resolve()
    rs_files: list[Path] = []
    for rs_file in sorted(root_resolved.rglob("*.rs")):
        rel_parts = rs_file.relative_to(root_resolved).parts
        if any(p in ("target", ".git") for p in rel_parts):
            continue
        # External integration tests (`crates/<crate>/tests/...`,
        # `apps/<app>/tests/...`) are test-only targets; every other `.rs` file
        # in the repository (including `build.rs`, `examples/`, `benches/`,
        # `bin/`, and all `src/`) is scanned.
        if (
            len(rel_parts) >= 3
            and rel_parts[0] in ("crates", "apps")
            and rel_parts[2] == "tests"
        ):
            continue
        rs_files.append(rs_file)
    return rs_files


def _walk_extraction_permit_toml(
    rel: str,
    is_workspace_crate: bool,
    value: object,
    path: tuple[str, ...],
    failures: list[str],
) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            next_path = path + (str(key),)
            if isinstance(key, str) and TEST_EXTRACTION_PERMIT_FEATURE in key:
                allowed_feature_def = (
                    rel == "crates/evo-core/Cargo.toml"
                    and next_path == ("features", TEST_EXTRACTION_PERMIT_FEATURE)
                )
                if not allowed_feature_def:
                    failures.append(
                        f"{rel}: {'.'.join(next_path)} must not reference {TEST_EXTRACTION_PERMIT_FEATURE!r}"
                    )
            _walk_extraction_permit_toml(rel, is_workspace_crate, item, next_path, failures)
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _walk_extraction_permit_toml(
                rel, is_workspace_crate, item, path + (str(idx),), failures
            )
    elif isinstance(value, str) and TEST_EXTRACTION_PERMIT_FEATURE in value:
        allowed_dev_dep = (
            is_workspace_crate
            and len(path) == 4
            and path[0] == "dev-dependencies"
            and path[2] == "features"
            and value == TEST_EXTRACTION_PERMIT_FEATURE
        )
        if not allowed_dev_dep:
            failures.append(
                f"{rel}: {'.'.join(path)} must not enable {TEST_EXTRACTION_PERMIT_FEATURE!r}"
            )


def check_extraction_permit_scope(root: Path) -> list[str]:
    """Ensure `test-extraction-permit` and `test_only_bypass_kill_switch` stay strictly test-only."""
    failures: list[str] = []
    root_resolved = root.resolve()

    evo_core_manifest = root_resolved / "crates/evo-core/Cargo.toml"
    manifests: list[Path] = []
    for manifest in sorted(root_resolved.rglob("Cargo.toml")):
        rel_parts = manifest.relative_to(root_resolved).parts
        if any(p in ("target", ".git") for p in rel_parts):
            continue
        manifests.append(manifest)

    saw_evo_core = False
    for manifest in manifests:
        rel = manifest.relative_to(root_resolved).as_posix()
        rel_parts = manifest.relative_to(root_resolved).parts
        is_workspace_crate = len(rel_parts) == 3 and rel_parts[0] in ("crates", "apps")
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        if manifest == evo_core_manifest:
            saw_evo_core = True
            features = data.get("features")
            if not isinstance(features, dict) or TEST_EXTRACTION_PERMIT_FEATURE not in features:
                failures.append(
                    f"{rel}: missing empty [features].{TEST_EXTRACTION_PERMIT_FEATURE}"
                )
            elif features[TEST_EXTRACTION_PERMIT_FEATURE] != []:
                failures.append(
                    f"{rel}: [features].{TEST_EXTRACTION_PERMIT_FEATURE} must be []"
                )
        _walk_extraction_permit_toml(rel, is_workspace_crate, data, (), failures)
    if not saw_evo_core:
        failures.append("crates/evo-core/Cargo.toml: missing manifest")

    permit_file = root_resolved / EXTRACTION_PERMIT_FILE
    if not permit_file.is_file():
        failures.append(f"{EXTRACTION_PERMIT_FILE}: missing extraction permit module")

    for parent in ("crates", "apps"):
        base = root_resolved / parent
        if not base.is_dir():
            continue
        for src_dir in sorted(base.glob("*/src")):
            if not src_dir.is_dir():
                continue
            for path in sorted(src_dir.rglob("*")):
                if not path.is_file():
                    continue
                rel = path.relative_to(root_resolved).as_posix()
                if rel == EXTRACTION_PERMIT_FILE:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
                if EXTRACTION_PERMIT_BYPASS in text:
                    failures.append(
                        f"{rel}: {EXTRACTION_PERMIT_BYPASS} is allowed under crates/*/src and apps/*/src only in {EXTRACTION_PERMIT_FILE}"
                    )
    return failures


def check_admit_policy_scope(root: Path) -> list[str]:
    """Ensure `AdmitPolicy` and `test-admit-policy` stay strictly test-only."""
    failures: list[str] = []
    manifest_paths = [root / "Cargo.toml"]
    for parent in ("crates", "apps"):
        base = root / parent
        if base.is_dir():
            manifest_paths.extend(sorted(base.glob("*/Cargo.toml")))

    evo_engine_manifest = root / "crates/evo-engine/Cargo.toml"
    for manifest in manifest_paths:
        if not manifest.is_file():
            continue
        rel = manifest.relative_to(root).as_posix()
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
        features = data.get("features", {})
        if isinstance(features, dict):
            for feat_name, members in features.items():
                if not isinstance(members, list):
                    continue
                if any(
                    isinstance(m, str) and TEST_ADMIT_POLICY_FEATURE in m
                    for m in members
                ):
                    failures.append(
                        f"{rel}: [features].{feat_name} enables {TEST_ADMIT_POLICY_FEATURE!r}"
                    )
        if manifest == evo_engine_manifest:
            if not isinstance(features, dict) or TEST_ADMIT_POLICY_FEATURE not in features:
                failures.append(
                    f"{rel}: missing empty [features].{TEST_ADMIT_POLICY_FEATURE}"
                )
            elif features[TEST_ADMIT_POLICY_FEATURE] != []:
                failures.append(
                    f"{rel}: [features].{TEST_ADMIT_POLICY_FEATURE} must be []"
                )
        _check_dependency_table(rel, "dependencies", data.get("dependencies"), failures)
        _check_dependency_table(
            rel, "build-dependencies", data.get("build-dependencies"), failures
        )
        ws = data.get("workspace", {})
        if isinstance(ws, dict):
            _check_dependency_table(
                rel, "workspace.dependencies", ws.get("dependencies"), failures
            )
        targets = data.get("target", {})
        if isinstance(targets, dict):
            for target_cfg, target_body in targets.items():
                if isinstance(target_body, dict):
                    _check_dependency_table(
                        rel,
                        f"target.{target_cfg}.dependencies",
                        target_body.get("dependencies"),
                        failures,
                    )
                    _check_dependency_table(
                        rel,
                        f"target.{target_cfg}.build-dependencies",
                        target_body.get("build-dependencies"),
                        failures,
                    )

    internal_dir = (root / "crates/evo-engine/src/memory_extract").resolve()
    root_resolved = root.resolve()
    rs_files = _production_rs_files(root_resolved)

    for rs_file in rs_files:
        rel = rs_file.relative_to(root_resolved).as_posix()
        code = _strip_rust_comments(rs_file.read_text(encoding="utf-8"))
        prod_code = _strip_cfg_test_items(code)
        in_internal = rs_file.resolve().is_relative_to(internal_dir)
        if not in_internal:
            if match := FORBIDDEN_PROD_SYMBOLS.search(prod_code):
                failures.append(
                    f"{rel}: production code references test-only symbol {match.group(0)!r}"
                )
            if match := FORBIDDEN_PROD_EXTRACT.search(prod_code):
                failures.append(
                    f"{rel}: production code calls or imports test-only extract ({match.group(0)!r})"
                )
            if TEST_ADMIT_POLICY_FEATURE in prod_code:
                failures.append(
                    f"{rel}: production code references feature {TEST_ADMIT_POLICY_FEATURE!r}"
                )
        else:
            for match in POLICY_FIELD_INIT.finditer(prod_code):
                rhs = match.group("rhs").strip()
                if rhs not in ("bool", "true"):
                    failures.append(
                        f"{rel}: non-test code sets {match.group('field')} to non-true value ({rhs!r})"
                    )
            if match := POLICY_FIELD_MUTATION.search(prod_code):
                failures.append(
                    f"{rel}: non-test code mutates AdmitPolicy ({match.group(0)!r})"
                )
            # Every public AdmitPolicy / *_with_policy item must be gated directly by
            # `#[cfg(feature = "test-admit-policy")]`.
            lines = prod_code.splitlines()
            for idx, line in enumerate(lines):
                if PUB_POLICY_DECL.search(line):
                    window = "\n".join(lines[max(0, idx - 4) : idx])
                    if f'cfg(feature = "{TEST_ADMIT_POLICY_FEATURE}")' not in window:
                        failures.append(
                            f"{rel}:{idx + 1}: public policy item is not gated by "
                            f"#[cfg(feature = {TEST_ADMIT_POLICY_FEATURE!r})]"
                        )
    return failures


def check_admission_word_list(rules: dict) -> list[str]:
    failures: list[str] = []
    admission = rules.get("admission")
    if not isinstance(admission, dict):
        return [f"{RULES}: missing [admission] table"]
    words = admission.get("secret_word_ordinary_followers")
    if not isinstance(words, list) or not words:
        return [f"{RULES}: [admission].secret_word_ordinary_followers must be a non-empty list"]
    seen: set[str] = set()
    for word in words:
        if not isinstance(word, str) or not word or not word.isascii() or not word.isalpha() or not word.islower():
            failures.append(
                f"{RULES}: invalid ordinary follower word {word!r} (expected lowercase ASCII letters)"
            )
            continue
        if word in seen:
            failures.append(f"{RULES}: duplicate ordinary follower word {word!r}")
        seen.add(word)
    return failures


def _valid_rel_posix(value: object, *, allow_trailing_slash: bool = False) -> bool:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        return False
    if value.startswith("/") or ":" in value:
        return False
    trimmed = value[:-1] if allow_trailing_slash and value.endswith("/") else value
    if not trimmed:
        return False
    parts = trimmed.split("/")
    return not any(part in ("", ".", "..") for part in parts)


def check_upstream_sources(root: Path) -> list[str]:
    """Validate governance/upstream-sources.toml fail-closed (plan2:AM-18)."""
    failures: list[str] = []
    root_resolved = root.resolve()
    target = root / UPSTREAM_SOURCES
    if target.is_symlink() or not target.is_file():
        return [f"{UPSTREAM_SOURCES}: missing or non-regular provenance register"]
    try:
        target.resolve().relative_to(root_resolved)
    except ValueError:
        return [f"{UPSTREAM_SOURCES}: escapes repository root"]
    try:
        data = tomllib.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        return [f"{UPSTREAM_SOURCES}: invalid UTF-8 TOML ({exc})"]

    if not isinstance(data, dict) or set(data.keys()) != {"source"}:
        return [f"{UPSTREAM_SOURCES}: top-level keys must be exactly ['source']"]
    sources = data.get("source")
    if not isinstance(sources, list) or not sources:
        return [f"{UPSTREAM_SOURCES}: [[source]] must be a non-empty array"]

    seen_names: set[str] = set()
    for idx, entry in enumerate(sources):
        label = f"{UPSTREAM_SOURCES}: source[{idx}]"
        if not isinstance(entry, dict) or set(entry.keys()) != UPSTREAM_SOURCE_KEYS:
            failures.append(f"{label}: keys must equal {sorted(UPSTREAM_SOURCE_KEYS)}")
            continue
        name = entry["name"]
        if not isinstance(name, str) or not name.strip():
            failures.append(f"{label}: name must be a non-empty string")
        else:
            if name in seen_names:
                failures.append(f"{label}: duplicate source name {name!r}")
            seen_names.add(name)

        repo = entry["repository"]
        if (
            not isinstance(repo, str)
            or not HTTPS_REPO_URL.fullmatch(repo)
            or "@" in repo
            or ".." in repo
        ):
            failures.append(f"{label}: repository must be a clean https:// URL")

        for field in ("commit", "first_public_commit", "license_blob"):
            val = entry[field]
            if not isinstance(val, str) or not HEX40.fullmatch(val):
                failures.append(f"{label}: {field} must be 40-char lowercase hex")

        commit_date = entry["commit_date"]
        if not isinstance(commit_date, str) or not re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}", commit_date
        ):
            failures.append(f"{label}: commit_date must be YYYY-MM-DD")
        else:
            try:
                datetime.date.fromisoformat(commit_date)
            except ValueError:
                failures.append(f"{label}: commit_date is not a valid calendar date")

        lic = entry["license"]
        if not isinstance(lic, str) or lic not in UPSTREAM_ALLOWED_LICENSES:
            failures.append(f"{label}: unapproved license {lic!r}")

        if not _valid_rel_posix(entry["license_file"]):
            failures.append(f"{label}: license_file must be a relative POSIX path")

        notice = entry["notice_file"]
        if notice != "" and not _valid_rel_posix(notice):
            failures.append(f"{label}: notice_file must be empty or a relative POSIX path")

        lic_sha = entry["license_sha256"]
        if not isinstance(lic_sha, str) or not HEX64.fullmatch(lic_sha):
            failures.append(f"{label}: license_sha256 must be 64-char lowercase hex")

        if type(entry["code_copied"]) is not bool or entry["code_copied"] is not False:
            failures.append(f"{label}: code_copied must be boolean false")

        anchor = entry["anchor"]
        if not isinstance(anchor, str) or not PLAN2_ANCHOR.fullmatch(anchor):
            failures.append(f"{label}: anchor must be a valid plan2 clause id")
        elif name == "Hy-Memory" and anchor != "plan2:AM-18":
            failures.append(f"{label}: Hy-Memory anchor must be 'plan2:AM-18'")

        used_in = entry["used_in"]
        if not isinstance(used_in, list) or not used_in:
            failures.append(f"{label}: used_in must be a non-empty list")
        else:
            seen_used: set[str] = set()
            for rel_used in used_in:
                if not _valid_rel_posix(rel_used, allow_trailing_slash=True):
                    failures.append(f"{label}: invalid used_in path {rel_used!r}")
                    continue
                if rel_used in seen_used:
                    failures.append(f"{label}: duplicate used_in path {rel_used!r}")
                    continue
                seen_used.add(rel_used)
                resolved_used = (root_resolved / rel_used.rstrip("/")).resolve()
                try:
                    resolved_used.relative_to(root_resolved)
                except ValueError:
                    failures.append(f"{label}: used_in path {rel_used!r} escapes root")
                    continue
                if rel_used.endswith("/"):
                    if not resolved_used.is_dir():
                        failures.append(f"{label}: used_in directory missing: {rel_used}")
                elif not resolved_used.exists():
                    failures.append(f"{label}: used_in path missing: {rel_used}")

        mechanisms = entry["mechanism"]
        if not isinstance(mechanisms, list) or not mechanisms:
            failures.append(f"{label}: mechanism must be a non-empty list")
        else:
            seen_mechs: set[str] = set()
            for midx, mech in enumerate(mechanisms):
                mlabel = f"{label}.mechanism[{midx}]"
                if not isinstance(mech, dict) or set(mech.keys()) != UPSTREAM_MECHANISM_KEYS:
                    failures.append(
                        f"{mlabel}: keys must equal {sorted(UPSTREAM_MECHANISM_KEYS)}"
                    )
                    continue
                mname = mech["name"]
                if not isinstance(mname, str) or not mname.strip():
                    failures.append(f"{mlabel}: name must be a non-empty string")
                else:
                    if mname in seen_mechs:
                        failures.append(f"{mlabel}: duplicate mechanism name {mname!r}")
                    seen_mechs.add(mname)
                for text_field in ("taken", "differs"):
                    tval = mech[text_field]
                    if not isinstance(tval, str) or not tval.strip():
                        failures.append(f"{mlabel}: {text_field} must be non-empty")
                mpaths = mech["paths"]
                if not isinstance(mpaths, list) or not mpaths:
                    failures.append(f"{mlabel}: paths must be a non-empty list")
                else:
                    seen_mpaths: set[str] = set()
                    for pidx, pitem in enumerate(mpaths):
                        plabel = f"{mlabel}.paths[{pidx}]"
                        if not isinstance(pitem, dict) or set(pitem.keys()) != UPSTREAM_PATH_KEYS:
                            failures.append(
                                f"{plabel}: keys must equal {sorted(UPSTREAM_PATH_KEYS)}"
                            )
                            continue
                        ppath = pitem["path"]
                        pblob = pitem["blob"]
                        if not _valid_rel_posix(ppath):
                            failures.append(f"{plabel}: path must be a relative POSIX path")
                        elif ppath in seen_mpaths:
                            failures.append(f"{plabel}: duplicate path {ppath!r}")
                        else:
                            seen_mpaths.add(ppath)
                        if not isinstance(pblob, str) or not HEX40.fullmatch(pblob):
                            failures.append(f"{plabel}: blob must be 40-char lowercase hex")

        if isinstance(name, str) and name in PINNED_UPSTREAM_SOURCES:
            pinned = PINNED_UPSTREAM_SOURCES[name]
            for field in (
                "repository",
                "commit",
                "commit_date",
                "first_public_commit",
                "license",
                "license_file",
                "license_blob",
                "license_sha256",
                "notice_file",
                "code_copied",
                "used_in",
                "anchor",
            ):
                if entry.get(field) != pinned[field]:
                    failures.append(
                        f"{label}: {field} drifted from pinned provenance value"
                    )
            pinned_mechs = pinned["mechanisms"]
            assert isinstance(pinned_mechs, dict)
            if isinstance(mechanisms, list):
                observed_mechs: dict[str, list[tuple[object, object]]] = {}
                for mech in mechanisms:
                    if isinstance(mech, dict) and isinstance(mech.get("name"), str):
                        mpaths = mech.get("paths")
                        if isinstance(mpaths, list):
                            observed_mechs[mech["name"]] = [
                                (p.get("path"), p.get("blob"))
                                for p in mpaths
                                if isinstance(p, dict)
                            ]
                if set(observed_mechs.keys()) != set(pinned_mechs.keys()):
                    failures.append(
                        f"{label}: mechanism set {sorted(observed_mechs.keys())} "
                        f"must equal pinned {sorted(pinned_mechs.keys())}"
                    )
                for mname, expected_paths in pinned_mechs.items():
                    if mname in observed_mechs and observed_mechs[mname] != expected_paths:
                        failures.append(
                            f"{label}: mechanism {mname!r} paths/blobs drifted from pinned provenance"
                        )
        elif isinstance(name, str) and name.strip():
            failures.append(
                f"{label}: unpinned upstream source {name!r}; review and pin in PINNED_UPSTREAM_SOURCES"
            )

    for required_name in sorted(PINNED_UPSTREAM_SOURCES):
        if required_name not in seen_names:
            failures.append(
                f"{UPSTREAM_SOURCES}: missing required pinned provenance entry {required_name!r}"
            )
    return failures


def check(root: Path) -> list[str]:
    rules = tomllib.loads((root / RULES).read_text(encoding="utf-8"))
    failures = []
    failures.extend(check_admission_word_list(rules))
    for path in VECTORS:
        cases = json.loads((root / path).read_text(encoding="utf-8"))["cases"]
        if not cases:
            failures.append(f"{path}: no cases")
        for case in cases:
            got = normalize(rules, case["kind"], case["raw"])
            if got != case["normalized"]:
                failures.append(f"{path}: {case['name']}: {got!r}")
    failures.extend(check_admit_policy_scope(root))
    failures.extend(check_extraction_permit_scope(root))
    failures.extend(check_upstream_sources(root))
    return failures


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path("."))
    failures = check(parser.parse_args().repo_root)
    for failure in failures:
        print(failure)
    print(f"memory extractor rules: {'FAIL' if failures else 'OK'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
