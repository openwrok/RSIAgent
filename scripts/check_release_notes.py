#!/usr/bin/env python3
"""Release-notes gate for rsia-v2.0-memory (plan2:A2-19). Reads only, writes nothing.

    python3 scripts/check_release_notes.py --notes <file> [--draft]

Without --draft the notes are checked as final: no pending placeholder, a real
owner approval link, and a host record for every named tool. With --draft those
three are listed as pending instead. Exit 0 passes, 1 fails, 2 bad arguments.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tomllib
import unicodedata
from pathlib import Path

PENDING = "待实测"
NOT_CLAIMED_SENTENCE = "本版本的机制已通过机制验收；效果没有经过对照实验验证"
APPROVALS = "governance/memory-policy-approvals.toml"
SOURCES = "governance/upstream-sources.toml"
SCOPE = "reports/support-scope.json"
HOST_RECORDS = "reports/host-support"
BANNED = ("任何MCP工具", "多宿主通用", "越用越聪明", "越改越好", "优于固定改进器", "自主发明算法")
EFFECT_WORDS = ("提升", "改善", "improve", "%", "％", "p值", "p=")
REQUIRED = (
    "spikes/ 与 docs/phase2/norms/ 是记录与定义，不是已支持的功能，其中补丁未应用，也不应照原样应用。",
    "撤权后现任发布须重新晋升。",
)
# Topics that the known-limits section has to name.
LIMITS = ("失败批", "50 份宿主登记", "128 个节点", "4,400")
# Display name, record stem, required tool.
TOOLS = (
    ("Claude Code", "claude-code", True),
    ("Codex", "codex", True),
    ("Antigravity", "antigravity", True),
    ("OpenCode", "opencode", True),
    ("pi", "pi", True),
    ("Gemini CLI", "gemini-cli", False),
    ("Cursor", "cursor", False),
)
RECORD_KEYS = {
    "tool", "tool_version", "binary_sha256", "platform", "tested_at_utc",
    "evidence_kind", "tools_listed", "watermark", "write_verified",
}
CARRIED, PARTLY, LATER, AS_IS = "二期承接", "部分承接", "延至三期", "维持现状"
DISPOSITIONS = {
    **dict.fromkeys(("E04", "E06", "E07", "E16.4"), CARRIED),
    **dict.fromkeys(
        ("E01", "E02", "E03", "E05", "E08", "E09", "E13", "E14", "E16.5", "E16.6", "E16"),
        PARTLY,
    ),
    **dict.fromkeys(("E10", "E11", "E12", "E15", "E17", "E18"), LATER),
    **dict.fromkeys(("E00", "E16.1", "E16.2", "E16.3"), AS_IS),
}
APPROVAL_LINE = re.compile(
    r"owner_approval: github_comment "
    r"https://github\.com/openwrok/RSIAgent/pull/[1-9][0-9]*#issuecomment-[1-9][0-9]*"
)


def normalize(text: str) -> str:
    """How wording is compared: NFKC, no invisible or Markdown marks, casefolded."""
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"\]\([^)\n]*\)", "]", text)  # a link keeps its label only
    text = "".join(
        c for c in text
        if unicodedata.category(c) != "Cf" and c != "\u034f" and not "\ufe00" <= c <= "\ufe0f"
    )
    return re.sub(r"[*`_~\[\]\\]", "", text).casefold()


def squeeze(text: str) -> str:
    return re.sub(r"\s", "", normalize(text))


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key {key!r}")
        result[key] = value
    return result


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)


def section(text: str, title: str) -> str | None:
    """The body of the one `## <title>` section, or None."""
    parts = re.split(r"(?m)^## +", text)
    found = [part for part in parts[1:] if part.split("\n", 1)[0].strip() == title]
    return found[0].split("\n", 1)[-1] if len(found) == 1 else None


def one_line(lines: list[str], key: str, errors: list[str]) -> str | None:
    found = [line for line in lines if line.startswith(key + ":")]
    if len(found) != 1:
        errors.append(f"exactly one `{key}:` line is required, found {len(found)}")
        return None
    return found[0]


def approval_entries(root: Path) -> list:
    """Every entry of the policy allow list; a missing or unreadable file raises."""
    data = tomllib.loads((root / APPROVALS).read_text(encoding="utf-8"))
    entries = []
    for value in data.values():
        if isinstance(value, dict):
            entries.append(value)
        elif isinstance(value, list):
            entries.extend(value)
    return entries


def check_effect(root: Path, text: str, lines: list[str], errors: list[str]) -> None:
    line = one_line(lines, "effect", errors)
    entries = approval_entries(root)
    if line == "effect: not_claimed":
        if NOT_CLAIMED_SENTENCE not in text:
            errors.append("effect not_claimed needs the fixed sentence")
        if entries:
            errors.append(f"effect not_claimed needs an empty {APPROVALS}")
        rest = text.replace(NOT_CLAIMED_SENTENCE, "")
        flat = squeeze(rest)
        for word in EFFECT_WORDS:
            if squeeze(word) in flat:
                errors.append(f"effect not_claimed forbids {word!r}")
    elif line == "effect: descriptive":
        if len(entries) != 1:
            errors.append(f"effect descriptive needs exactly one entry in {APPROVALS}")
            return
        digest = entries[0].get("report_sha256") if isinstance(entries[0], dict) else None
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"{APPROVALS} entry has no report_sha256")
        elif digest not in text:
            errors.append("effect descriptive needs the report SHA-256 in the notes")
    elif line is not None:
        errors.append("effect must be exactly not_claimed or descriptive")


def check_wording(text: str, lines: list[str], errors: list[str]) -> None:
    flat = squeeze(text)
    for phrase in BANNED:
        if squeeze(phrase) in flat:
            errors.append(f"banned wording {phrase!r}")
    if "已签名" in flat:
        errors.append("nothing may be called signed")
    if one_line(lines, "tag_signature", errors) not in (None, "tag_signature: none"):
        errors.append("tag_signature must be none")
    one_line(lines, "spec_review", errors)
    limits = section(text, "已知限制")
    if limits is None:
        errors.append("exactly one `## 已知限制` section is required")
    else:
        for topic in LIMITS:
            if topic not in limits:
                errors.append(f"known limits do not mention {topic!r}")
    for sentence in REQUIRED:
        if sentence not in text:
            errors.append(f"required sentence missing: {sentence}")


def check_record(path: Path, stem: str) -> dict:
    record = _json(path)
    if not isinstance(record, dict) or set(record) != RECORD_KEYS:
        raise ValueError("record keys differ from the host record format")
    if record["tool"] != stem or not isinstance(record["write_verified"], bool):
        raise ValueError("record tool or write_verified is wrong")
    return record


def check_tools(root: Path, lines: list[str], draft: bool, errors, pending) -> None:
    for name, stem, required in TOOLS:
        words = r"[\s-]*".join(map(re.escape, normalize(name).split()))
        pattern = re.compile(rf"(?<![a-z0-9]){words}(?![a-z0-9])")
        # A record path is not a mention of the tool.
        named = [
            line for line in lines
            if pattern.search(normalize(re.sub(rf"{HOST_RECORDS}/[a-z-]+\.json", "", line)))
        ]
        if not named:
            continue
        path = root / HOST_RECORDS / f"{stem}.json"
        if not path.exists():
            if draft and all(PENDING in line for line in named):
                pending.append(f"{name}: no host record")
            else:
                errors.append(f"{name} is named without a record {path.relative_to(root)}")
            continue
        try:
            record = check_record(path, stem)
        except (OSError, ValueError) as error:
            errors.append(f"{path.relative_to(root)}: {error}")
            continue
        if not record["write_verified"]:
            if required:
                errors.append(f"{name} is a required tool without a verified write")
            elif not any(squeeze("只能取回，不能写入") in squeeze(line) for line in named):
                errors.append(f"{name} must be marked 只能取回，不能写入")


def check_uncovered(root: Path, text: str, errors: list[str]) -> None:
    scopes = _json(root / SCOPE)["e_scopes"]
    if set(scopes) != set(DISPOSITIONS):
        errors.append(f"{SCOPE} tasks differ from the disposition table of this script")
    body = section(text, "未覆盖范围")
    if body is None:
        errors.append("exactly one `## 未覆盖范围` section is required")
        return
    rows = re.findall(r"(?m)^\| *(E[0-9]{2}(?:\.[0-9])?) *\| *([^|]*?) *\|", body)
    if len(rows) != len(dict(rows)):
        errors.append("a task is listed twice in 未覆盖范围")
    listed = dict(rows)
    for task, disposition in DISPOSITIONS.items():
        if listed.get(task) != disposition:
            errors.append(f"未覆盖范围: {task} must be {disposition}, found {listed.get(task)!r}")
    for task in sorted(set(listed) - set(DISPOSITIONS)):
        errors.append(f"未覆盖范围: unknown task {task}")


def check_sources(root: Path, text: str, errors: list[str]) -> None:
    """The registry is well formed and the notes name every registered source."""
    sources = tomllib.loads((root / SOURCES).read_text(encoding="utf-8")).get("source")
    if not sources:
        errors.append(f"{SOURCES} registers no source")
        return
    for source in sources:
        name = source["name"]
        bad = []
        if not re.fullmatch(r"[0-9a-f]{40}", source["commit"]):
            bad.append("commit")
        if not source["license"]:
            bad.append("license")
        if not re.fullmatch(r"[0-9a-f]{64}", source["license_sha256"]):
            bad.append("license_sha256")
        if not source["used_in"] or not all((root / p).exists() for p in source["used_in"]):
            bad.append("used_in")
        blobs = [p["blob"] for m in source["mechanism"] for p in m["paths"]]
        if not blobs or not all(re.fullmatch(r"[0-9a-f]{40}", blob) for blob in blobs):
            bad.append("mechanism paths")
        if bad:
            errors.append(f"{SOURCES}: {name}: bad {', '.join(bad)}")
        if name not in text:
            errors.append(f"the notes do not name the registered source {name}")


def check(root: Path, notes: Path, draft: bool) -> tuple[list[str], list[str]]:
    errors: list[str] = []
    pending: list[str] = []
    try:
        text = notes.read_text(encoding="utf-8")
        lines = [line.rstrip() for line in text.splitlines()]
        check_effect(root, text, lines, errors)
        check_wording(text, lines, errors)
        check_tools(root, lines, draft, errors, pending)
        check_uncovered(root, text, errors)
        check_sources(root, text, errors)
        approval = one_line(lines, "owner_approval", errors)
        if approval is not None and not APPROVAL_LINE.fullmatch(approval):
            if draft and approval == f"owner_approval: {PENDING}":
                pending.append("owner approval link")
            else:
                errors.append("owner_approval must be a github_comment link")
        count = text.count(PENDING)
        if count:
            message = f"{count} placeholder(s) {PENDING}"
            (pending if draft else errors).append(message)
        digest = hashlib.sha256(notes.read_bytes()).hexdigest()
        print(f"notes sha256: {digest}")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        errors.append(f"cannot check: {type(error).__name__}: {error}")
    return errors, pending


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--notes", type=Path, required=True)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--draft", action="store_true")
    args = parser.parse_args(argv)
    errors, pending = check(args.repo_root, args.notes, args.draft)
    for item in pending:
        print(f"PENDING: {item}")
    for item in errors:
        print(f"FAIL: {item}", file=sys.stderr)
    if not errors:
        print("release notes: draft passes" if args.draft else "release notes: pass")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
