#!/usr/bin/env python3
"""Run governance/memory-extractor.toml over the signal vectors (plan2:D-64).

The Rust normalizer is hand written and tested against the same vectors, so a
rule that disagrees with the code shows up on one side or the other.
"""
from __future__ import annotations

import argparse
import json
import re
import string
import sys
import tomllib
import unicodedata
from pathlib import Path

RULES = "governance/memory-extractor.toml"
VECTORS = (
    "docs/phase2/norms/n5-memory-manage-ops/vectors/signal-normalization.json",
    "crates/evo-storage/tests/vectors/memory-signal-boundaries.json",
)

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


def check(root: Path) -> list[str]:
    rules = tomllib.loads((root / RULES).read_text(encoding="utf-8"))
    failures = []
    for path in VECTORS:
        cases = json.loads((root / path).read_text(encoding="utf-8"))["cases"]
        if not cases:
            failures.append(f"{path}: no cases")
        for case in cases:
            got = normalize(rules, case["kind"], case["raw"])
            if got != case["normalized"]:
                failures.append(f"{path}: {case['name']}: {got!r}")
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
