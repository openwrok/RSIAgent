#!/usr/bin/env python3
"""Static regression scan (MT-17) and route/tool surface assertions (MT-19).

Honest boundary (plan2:ER-16, plan2:MT-17):
This scan checks only that RSIA source code contains zero references to host
configuration paths listed in governance/host-config-paths.txt and zero
training/weight-tuning substrings listed in governance/vendor-path-denylist.txt.
It makes no claim about provider-side data retention or processing.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

SCANNED_EXTENSIONS = frozenset({".rs", ".py", ".mjs", ".js", ".sh", ".toml"})
EXCLUDED_TOP_DIRS = frozenset({"target", "eval", ".git", "out"})
HOST_PATH_EXCEPTION_PATH_RE = re.compile(r"^scripts/test_[A-Za-z0-9_]+\.py$")


@dataclass(frozen=True)
class HostPathScanException:
    path: str
    reason: str


# Per-file registered exceptions for host-config-paths.txt matches only (plan2:MT-17).
# Never loosens directory/extension scan rules and never exempts vendor-path-denylist.txt.
EXPECTED_HOST_PATH_EXCEPTION_COUNT = 2
HOST_PATH_SCAN_EXCEPTIONS: tuple[HostPathScanException, ...] = (
    HostPathScanException(
        path="scripts/test_runner_sandbox.py",
        reason=(
            "Unit test fixture strings verifying that eval/runner/sandbox.py moves listed "
            "host-configuration paths out of evaluation worktrees rather than reading host config."
        ),
    ),
    HostPathScanException(
        path="scripts/test_two_arm_runner.py",
        reason=(
            "Unit test fixture strings verifying that two-arm runner sandbox enforcement moves "
            "listed host-configuration paths out of worktrees and rejects reappearance."
        ),
    ),
)
PHASE_ORDER = ("baseline", "A-0a-Bind", "A-1", "A-2")
EXPECTED_BRIDGE_TOOLS = frozenset({"evo_prepare", "evo_feedback", "evo_propose", "evo_inspect"})
EXPECTED_BFF_KINDS = frozenset({"static", "health", "render", "view"})
MODEL_PROXY_PATTERNS = (
    "/v1/messages",
    "/v1/chat/completions",
    "/v1/responses",
    "/v1/completions",
    "/v1/models",
    "/v1beta/models",
)


@dataclass(frozen=True)
class ScanHit:
    path: str
    lineno: int
    source: str
    term: str


@dataclass
class Mt17Result:
    host_paths: list[str] = field(default_factory=list)
    vendor_terms: list[str] = field(default_factory=list)
    scanned_files: int = 0
    hits: list[ScanHit] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


@dataclass
class Mt19Result:
    stage: str = ""
    serve_routes: set[tuple[str, str]] = field(default_factory=set)
    expected_routes: set[tuple[str, str]] = field(default_factory=set)
    bridge_tools: set[str] = field(default_factory=set)
    bff_route_groups: int = 0
    model_proxy_hits: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


def _read_denylist(path: Path, label: str, errors: list[str]) -> list[str]:
    if not path.is_file():
        errors.append(f"missing required denylist file: {label}")
        return []
    entries: list[str] = []
    seen_lower: set[str] = set()
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        entry = raw.strip()
        if not entry or entry.startswith("#"):
            continue
        key = entry.lower()
        if key in seen_lower:
            errors.append(f"duplicate entry in {label}:{lineno}: {entry}")
            continue
        seen_lower.add(key)
        entries.append(entry)
    if not entries:
        errors.append(f"denylist file is empty: {label}")
    return entries


def _compile_host_path_pattern(entry: str) -> re.Pattern[str]:
    escaped = re.escape(entry)
    if entry.startswith("."):
        # Require a path/token boundary before a leading dot so real dotfile/dotdir
        # paths match while fixture filenames like `claude-code.mcp.json` do not.
        return re.compile(rf"(?<![A-Za-z0-9_-]){escaped}")
    return re.compile(escaped)


def _validate_host_path_exceptions(
    exceptions: tuple[HostPathScanException, ...],
    expected_count: int,
    errors: list[str],
) -> frozenset[str]:
    if len(exceptions) != expected_count:
        errors.append(
            f"MT-17 host-path exception count mismatch: expected exactly {expected_count}, "
            f"found {len(exceptions)}"
        )
    exempt: set[str] = set()
    for entry in exceptions:
        if not HOST_PATH_EXCEPTION_PATH_RE.fullmatch(entry.path):
            errors.append(
                f"MT-17 host-path exception outside allowed scripts/test_*.py scope: {entry.path}"
            )
            continue
        if not entry.reason.strip():
            errors.append(f"MT-17 host-path exception missing reason: {entry.path}")
            continue
        if entry.path in exempt:
            errors.append(f"duplicate MT-17 host-path exception: {entry.path}")
            continue
        exempt.add(entry.path)
    return frozenset(exempt)


def check_mt17_regression_scan(
    repo_root: Path,
    *,
    host_path_exceptions: tuple[HostPathScanException, ...] = HOST_PATH_SCAN_EXCEPTIONS,
    expected_exception_count: int = EXPECTED_HOST_PATH_EXCEPTION_COUNT,
) -> Mt17Result:
    res = Mt17Result()
    host_file = repo_root / "governance/host-config-paths.txt"
    vendor_file = repo_root / "governance/vendor-path-denylist.txt"

    res.host_paths = _read_denylist(host_file, "governance/host-config-paths.txt", res.errors)
    res.vendor_terms = _read_denylist(vendor_file, "governance/vendor-path-denylist.txt", res.errors)
    exempt_host_path_files = _validate_host_path_exceptions(
        host_path_exceptions,
        expected_exception_count,
        res.errors,
    )

    if len(res.host_paths) < 8:
        res.errors.append(
            f"governance/host-config-paths.txt must keep at least 8 entries, found {len(res.host_paths)}"
        )
    if len(res.vendor_terms) < 3:
        res.errors.append(
            f"governance/vendor-path-denylist.txt must keep at least 3 entries, found {len(res.vendor_terms)}"
        )

    overlap = {h.lower() for h in res.host_paths} & {v.lower() for v in res.vendor_terms}
    if overlap:
        res.errors.append(
            "duplicate entries across host-config-paths.txt and vendor-path-denylist.txt: "
            + ", ".join(sorted(overlap))
        )

    host_patterns = [(term, _compile_host_path_pattern(term)) for term in res.host_paths]
    vendor_patterns = [(term, re.compile(re.escape(term), re.IGNORECASE)) for term in res.vendor_terms]

    for path in sorted(repo_root.rglob("*")):
        if not path.is_file() or path.suffix not in SCANNED_EXTENSIONS:
            continue
        rel = path.relative_to(repo_root)
        if rel.parts and rel.parts[0] in EXCLUDED_TOP_DIRS:
            continue
        res.scanned_files += 1
        rel_posix = rel.as_posix()
        skip_host_paths = rel_posix in exempt_host_path_files
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), 1):
            if not skip_host_paths:
                for term, pat in host_patterns:
                    if pat.search(line):
                        res.hits.append(ScanHit(rel_posix, lineno, "host-config-paths.txt", term))
            for term, pat in vendor_patterns:
                if pat.search(line):
                    res.hits.append(ScanHit(rel_posix, lineno, "vendor-path-denylist.txt", term))

    if res.hits:
        res.errors.append(f"MT-17 regression scan found {len(res.hits)} forbidden match(es)")
    return res


def _strip_rust_comments_and_tests(source: str) -> str:
    """Strip Rust line/block comments and drop the trailing #[cfg(test)] module."""
    out: list[str] = []
    i = 0
    n = len(source)
    in_str = False
    while i < n:
        ch = source[i]
        if in_str:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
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
                    i += 1
            continue
        out.append(ch)
        i += 1
    cleaned = "".join(out)
    test_marker = re.search(r"#\[cfg\(test\)\]", cleaned)
    return cleaned[: test_marker.start()] if test_marker else cleaned


def _split_top_level_args(arg_text: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_str = False
    i = 0
    while i < len(arg_text):
        ch = arg_text[i]
        if in_str:
            buf.append(ch)
            if ch == "\\" and i + 1 < len(arg_text):
                buf.append(arg_text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            buf.append(ch)
        elif ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_balanced_call_args(source: str, open_paren_idx: int) -> tuple[str, int]:
    depth = 0
    in_str = False
    i = open_paren_idx
    while i < len(source):
        ch = source[i]
        if in_str:
            if ch == "\\" and i + 1 < len(source):
                i += 2
                continue
            if ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return source[open_paren_idx + 1 : i], i + 1
        i += 1
    raise ValueError("unbalanced parentheses in .route(...) call")


def _extract_review_route(repo_root: Path, errors: list[str]) -> str | None:
    reg_path = repo_root / "crates/evo-core/src/management_registry.rs"
    if not reg_path.is_file():
        errors.append("missing crates/evo-core/src/management_registry.rs")
        return None
    text = _strip_rust_comments_and_tests(reg_path.read_text(encoding="utf-8"))
    m = re.search(r"pub\s+const\s+REVIEW_ROUTE\s*:\s*&str\s*=\s*concat!\(([^)]+)\)", text)
    if not m:
        errors.append("unable to resolve REVIEW_ROUTE in management_registry.rs")
        return None
    lits = re.findall(r'"([^"]*)"', m.group(1))
    if not lits:
        errors.append("empty REVIEW_ROUTE concat! in management_registry.rs")
        return None
    return "".join(lits)


def _extract_serve_routes(repo_root: Path, errors: list[str]) -> set[tuple[str, str]]:
    http_path = repo_root / "crates/evo-http/src/lib.rs"
    if not http_path.is_file():
        errors.append("missing crates/evo-http/src/lib.rs")
        return set()
    code = _strip_rust_comments_and_tests(http_path.read_text(encoding="utf-8"))
    review_route = _extract_review_route(repo_root, errors)

    tool_paths: list[str] = []
    m_tools = re.search(r"const\s+TOOL_ROUTE_PATHS\s*:\s*\[&str;\s*\d+\]\s*=\s*\[([^\]]+)\]", code)
    if m_tools:
        tool_paths = re.findall(r'"([^"]*)"', m_tools.group(1))

    routes: set[tuple[str, str]] = set()
    pos = 0
    for match in re.finditer(r"\.route\s*\(", code):
        if match.start() < pos:
            continue
        open_idx = match.end() - 1
        try:
            arg_text, next_pos = _extract_balanced_call_args(code, open_idx)
        except ValueError as exc:
            errors.append(str(exc))
            continue
        pos = next_pos
        args = _split_top_level_args(arg_text)
        if len(args) != 2:
            errors.append(f"unexpected .route(...) arity: {arg_text[:80]}")
            continue
        path_expr, handler_expr = args
        resolved_path: str | None = None
        m_lit = re.fullmatch(r'"([^"]+)"', path_expr)
        if m_lit:
            resolved_path = m_lit.group(1)
        else:
            m_idx = re.fullmatch(r"TOOL_ROUTE_PATHS\[(\d+)\]", path_expr)
            if m_idx:
                idx = int(m_idx.group(1))
                if idx < len(tool_paths):
                    resolved_path = tool_paths[idx]
            elif path_expr.endswith("REVIEW_ROUTE") and review_route is not None:
                resolved_path = review_route
        if resolved_path is None:
            errors.append(f"unresolved serve route path expression: {path_expr}")
            continue

        methods = re.findall(r"\b(get|post|put|delete|patch|head|options|any|trace)\s*\(", handler_expr)
        if not methods:
            errors.append(f"unresolved HTTP method for route {resolved_path}: {handler_expr[:60]}")
            continue
        for method in methods:
            pair = (method.upper(), resolved_path)
            if pair in routes:
                errors.append(f"duplicate serve route: {pair[0]} {pair[1]}")
            routes.add(pair)
    return routes


def _check_bridge_tools(repo_root: Path, res: Mt19Result) -> None:
    schema_path = repo_root / "crates/evo-mcp-schema/src/lib.rs"
    if not schema_path.is_file():
        res.errors.append("missing crates/evo-mcp-schema/src/lib.rs")
        return
    code = _strip_rust_comments_and_tests(schema_path.read_text(encoding="utf-8"))
    m_count = re.search(r"pub\s+const\s+TOOL_COUNT\s*:\s*usize\s*=\s*(\d+)\s*;", code)
    if not m_count or int(m_count.group(1)) != 4:
        res.errors.append("evo-mcp-schema TOOL_COUNT must equal 4")
    names = set(re.findall(r'pub\s+const\s+TOOL_[A-Z0-9_]+_NAME\s*:\s*&str\s*=\s*"([^"]+)"\s*;', code))
    res.bridge_tools = names
    if names != EXPECTED_BRIDGE_TOOLS:
        res.errors.append(
            f"bridge MCP tool set mismatch: actual={sorted(names)} expected={sorted(EXPECTED_BRIDGE_TOOLS)}"
        )

    bridge_server = repo_root / "crates/evo-bridge/src/bridge/server.rs"
    if not bridge_server.is_file():
        res.errors.append("missing crates/evo-bridge/src/bridge/server.rs")
        return
    bcode = _strip_rust_comments_and_tests(bridge_server.read_text(encoding="utf-8"))
    if "v1_model_tools" not in bcode:
        res.errors.append("evo-bridge server.rs must consume evo_mcp_schema::v1_model_tools")
    for pat in MODEL_PROXY_PATTERNS:
        if pat in bcode:
            res.model_proxy_hits.append(f"crates/evo-bridge/src/bridge/server.rs:{pat}")


def _extract_balanced_brace_body(source: str, open_brace_idx: int) -> str:
    depth = 0
    in_quote: str | None = None
    i = open_brace_idx
    while i < len(source):
        ch = source[i]
        if in_quote is not None:
            if ch == "\\" and i + 1 < len(source):
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[open_brace_idx + 1 : i]
        i += 1
    raise ValueError("unbalanced braces in BFF route(url)")


def _check_bff_routes(repo_root: Path, res: Mt19Result) -> None:
    bff_path = repo_root / "frontend/hub/bff.mjs"
    if not bff_path.is_file():
        res.errors.append("missing frontend/hub/bff.mjs")
        return
    text = bff_path.read_text(encoding="utf-8")
    for pat in MODEL_PROXY_PATTERNS:
        if pat in text:
            res.model_proxy_hits.append(f"frontend/hub/bff.mjs:{pat}")
    m_fn = re.search(r"function\s+route\s*\(\s*url\s*\)\s*\{", text)
    if not m_fn:
        res.errors.append("unable to parse route(url) in frontend/hub/bff.mjs")
        return
    try:
        body = _extract_balanced_brace_body(text, m_fn.end() - 1)
    except ValueError as exc:
        res.errors.append(str(exc))
        return
    kinds = set(re.findall(r"kind\s*:\s*'([a-z_]+)'", body))
    res.bff_route_groups = len(kinds)
    if kinds != EXPECTED_BFF_KINDS:
        res.errors.append(
            f"BFF route groups mismatch: actual={sorted(kinds)} expected={sorted(EXPECTED_BFF_KINDS)}"
        )


def check_mt19_route_surface(repo_root: Path, stage: str = "A-0a-Bind") -> Mt19Result:
    res = Mt19Result(stage=stage)
    if stage not in PHASE_ORDER:
        res.errors.append(f"unknown route stage: {stage}")
        return res

    routes_json_path = repo_root / "docs/phase2/norms/n4-http-routes/routes.json"
    if not routes_json_path.is_file():
        res.errors.append("missing docs/phase2/norms/n4-http-routes/routes.json")
        return res
    doc = json.loads(routes_json_path.read_text(encoding="utf-8"))
    allowed_phases = set(PHASE_ORDER[: PHASE_ORDER.index(stage) + 1])
    expected: set[tuple[str, str]] = {
        (entry["method"].upper(), entry["path"])
        for entry in doc["routes"]
        if entry["phase"] in allowed_phases
    }
    expected_count = doc["route_count_by_phase"][stage]
    if len(expected) != expected_count:
        res.errors.append(
            f"routes.json internal count mismatch for {stage}: {len(expected)} != {expected_count}"
        )
    res.expected_routes = expected

    actual = _extract_serve_routes(repo_root, res.errors)
    res.serve_routes = actual

    for method, path in sorted(actual):
        for pat in MODEL_PROXY_PATTERNS:
            if pat in path:
                res.model_proxy_hits.append(f"crates/evo-http/src/lib.rs:{method} {path}")

    missing = expected - actual
    extra = actual - expected
    if missing:
        res.errors.append(
            "missing expected serve routes: " + ", ".join(f"{m} {p}" for m, p in sorted(missing))
        )
    if extra:
        res.errors.append(
            "unexpected serve routes: " + ", ".join(f"{m} {p}" for m, p in sorted(extra))
        )

    _check_bridge_tools(repo_root, res)
    _check_bff_routes(repo_root, res)

    if res.model_proxy_hits:
        res.errors.append(
            "forbidden model-forwarding proxy route(s) detected: " + ", ".join(res.model_proxy_hits)
        )
    return res


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run MT-17 regression scan and MT-19 route surface check.")
    parser.add_argument("--repo-root", default=".", help="Repository root path")
    parser.add_argument("--stage", default="A-0a-Bind", choices=PHASE_ORDER, help="Expected serve route stage")
    parser.add_argument("--only-mt17", action="store_true", help="Run only MT-17 regression scan")
    parser.add_argument("--only-mt19", action="store_true", help="Run only MT-19 route surface check")
    args = parser.parse_args(argv)

    root = Path(args.repo_root).resolve()
    failed = False

    if not args.only_mt19:
        r17 = check_mt17_regression_scan(root)
        for hit in r17.hits:
            print(f"FORBIDDEN_MATCH {hit.path}:{hit.lineno} [{hit.source}] {hit.term}", file=sys.stderr)
        for err in r17.errors:
            print(f"MT17_ERROR: {err}", file=sys.stderr)
        if r17.errors:
            failed = True
        else:
            print(
                f"REGRESSION_SCAN_OK host_paths={len(r17.host_paths)} "
                f"vendor_terms={len(r17.vendor_terms)} scanned={r17.scanned_files} hits=0"
            )

    if not args.only_mt17:
        r19 = check_mt19_route_surface(root, stage=args.stage)
        for err in r19.errors:
            print(f"MT19_ERROR: {err}", file=sys.stderr)
        if r19.errors:
            failed = True
        else:
            print(
                f"ROUTE_SURFACE_OK stage={r19.stage} serve_routes={len(r19.serve_routes)} "
                f"bridge_tools={len(r19.bridge_tools)} bff_route_groups={r19.bff_route_groups} "
                f"model_proxy_routes=0"
            )

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
