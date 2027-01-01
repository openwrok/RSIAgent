#!/usr/bin/env python3
"""Read-only checker for phase-2 non-goals N-01..N-19 (plan2:D-61, plan2:A2-19, plan2:A3-08, plan2:A4-10)."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA_VERSION = "rsia.non_goals_check.v1"
RELEASE_TAGS = ("rsia-v2.0-memory", "rsia-v2.1-evolved", "rsia-v2.2")
ALL_IDS = tuple(f"N-{i:02d}" for i in range(1, 20))
VALID_STATUSES = frozenset({"pass", "fail", "withdrawn", "deferred"})

EXPECTED_ELASTIC_POLICY_FIELDS = (
    ("schema_version", "String"),
    ("significant_gain_micros", "i32"),
    ("stagnation_abs_gain_micros", "i32"),
    ("stagnation_window", "u8"),
    ("max_focus_actions", "u8"),
    ("fairness_wait_rounds", "u8"),
)
FORBIDDEN_WASM_CRATES = frozenset({"wasmtime", "wasmer", "wasmi"})
BASE_MODEL_STAGES = frozenset({"ReflectFailure", "ReflectSuccess", "Merge", "Rank", "Consolidate"})
ALLOWED_EXTRA_MODEL_STAGE = "ProposeImprover"
PAIRED_BERNSTEIN_V2_SHA256 = "696b7512534dc33c10e93cb998e9d36c0d05632aec802916bc61e4443e5f5a39"
REQUIRED_TOKEN_ENV_VARS = (
    "RSIA_HTTP_TOKEN",
    "RSIA_HOST_TOKEN",
    "RSIA_ADMIN_TOKEN",
    "RSIA_EVALUATOR_TOKEN",
    "RSIA_MANAGEMENT_TOKEN",
)
COMPLETED_STATUSES = frozenset({"verified", "complete", "completed", "done"})
FORBIDDEN_N14_CLAIMS = (
    "\u8d8a\u6539\u8d8a\u597d",
    "\u4f18\u4e8e\u56fa\u5b9a\u6539\u8fdb\u5668",
    "\u81ea\u4e3b\u53d1\u660e\u7b97\u6cd5",
)


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


# Single C-level regexes scanning Rust literals and top-level comment boundaries.
# Note: `\\[\s\S]` (not `\\.`) is required so Rust `\<newline>` string line
# continuations inside string literals never desynchronize quote matching.
# Comment scanning intentionally separates top-level literals from block-comment
# nesting (`_BLOCK_COMMENT_DELIM_RE`) so quotes or apostrophes inside `/* ... */`
# can never swallow following Rust code.
_RUST_TOP_RE = re.compile(
    r'(?P<raw>(?<![A-Za-z0-9_])[bc]?r(#*)"[\s\S]*?"\2)'
    r'|(?P<str>(?:(?<![A-Za-z0-9_])[bc])?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<chr>(?:(?<![A-Za-z0-9_])b)?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\])')"
    r"|(?P<line>//[^\n]*)"
    r"|(?P<bopen>/\*)"
)
_BLOCK_COMMENT_DELIM_RE = re.compile(r"/\*|\*/")
_RUST_SCAN_RE = re.compile(
    r'(?<![A-Za-z0-9_])[bc]?r(#*)"[\s\S]*?"\1'
    r'|(?:(?<![A-Za-z0-9_])[bc])?"(?:\\[\s\S]|[^"\\])*"'
    r"|(?:(?<![A-Za-z0-9_])b)?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\])'"
    r"|(?P<tok>[{}\[\];])"
)
_RUST_PAREN_RE = re.compile(
    r'(?<![A-Za-z0-9_])[bc]?r(#*)"[\s\S]*?"\1'
    r'|(?:(?<![A-Za-z0-9_])[bc])?"(?:\\[\s\S]|[^"\\])*"'
    r"|(?:(?<![A-Za-z0-9_])b)?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\])'"
    r"|(?P<tok>[()])"
)
_RUST_DELIM_RE = re.compile(
    r'(?<![A-Za-z0-9_])[bc]?r(#*)"[\s\S]*?"\1'
    r'|(?:(?<![A-Za-z0-9_])[bc])?"(?:\\[\s\S]|[^"\\])*"'
    r"|(?:(?<![A-Za-z0-9_])b)?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\])'"
    r"|(?P<tok>[{}\[\](),])"
)
_RUST_STRING_RE = re.compile(
    r'(?P<raw>(?<![A-Za-z0-9_])[bc]?r(#*)"[\s\S]*?"\2)'
    r'|(?P<str>(?:(?<![A-Za-z0-9_])[bc])?"(?:\\[\s\S]|[^"\\])*")'
    r"|(?P<chr>(?:(?<![A-Za-z0-9_])b)?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[\s\S])|[^'\\])')"
)


def _strip_rust_string_literals(src: str, *, preserve: frozenset[str] = frozenset()) -> str:
    """Replace Rust string/char literals with empty placeholders while keeping line boundaries.

    Intended only for Rust-code syntax checks (such as N-04 pool openers and N-07
    field shorthands and assignments). Rules that inspect SQL inside strings (such
    as N-13 skill_fts) must continue reading the unstripped source.
    """

    def _replace(match: re.Match[str]) -> str:
        lit = match.group(0)
        if lit in preserve:
            return lit
        if match.lastgroup == "chr":
            return "''"
        newlines = "\n" * lit.count("\n")
        return '""' + newlines

    return _RUST_STRING_RE.sub(_replace, src)


def _strip_rust_comments(src: str) -> str:
    """Strip Rust // and nested /* ... */ comments while preserving literals.

    Inside block comments only `/*` and `*/` delimiters are recognized so quotes
    and apostrophes in comment prose never desynchronize comment termination.
    """
    out: list[str] = []
    pos = 0
    n = len(src)
    while pos < n:
        m = _RUST_TOP_RE.search(src, pos)
        if not m:
            out.append(src[pos:])
            break
        if m.start() > pos:
            out.append(src[pos : m.start()])
        kind = m.lastgroup
        if kind in ("raw", "str", "chr"):
            out.append(m.group(0))
            pos = m.end()
        elif kind == "line":
            pos = m.end()
        elif kind == "bopen":
            depth = 1
            cursor = m.end()
            while depth > 0:
                bm = _BLOCK_COMMENT_DELIM_RE.search(src, cursor)
                if not bm:
                    cursor = n
                    break
                if bm.group(0) == "/*":
                    depth += 1
                else:
                    depth -= 1
                cursor = bm.end()
            newlines = src[m.start() : cursor].count("\n")
            if newlines:
                out.append("\n" * newlines)
            pos = cursor
    return "".join(out)


def _skip_rust_item(src: str, pos: int) -> int:
    """Advance past attributes and one Rust item ending in balanced `{...}` or `;`."""
    n = len(src)
    i = pos
    while i < n:
        while i < n and src[i].isspace():
            i += 1
        if i + 1 < n and src[i] == "#" and src[i + 1] == "[":
            depth = 0
            for m in _RUST_SCAN_RE.finditer(src, i):
                tok = m.group("tok")
                if tok == "[":
                    depth += 1
                elif tok == "]":
                    depth -= 1
                    if depth == 0:
                        i = m.end()
                        break
            else:
                return n
            continue
        break
    brace_depth = 0
    for m in _RUST_SCAN_RE.finditer(src, i):
        tok = m.group("tok")
        if not tok:
            continue
        if brace_depth == 0:
            if tok == ";":
                return m.end()
            if tok == "{":
                brace_depth = 1
        else:
            if tok == "{":
                brace_depth += 1
            elif tok == "}":
                brace_depth -= 1
                if brace_depth == 0:
                    return m.end()
    return n


def _strip_cfg_test_items(src: str, *, include_test_seams: bool = True) -> str:
    """Remove items gated by #[cfg(test)] (and optionally #[cfg(feature = "test-seams")])."""
    clean = _strip_rust_comments(src)
    pattern = (
        r'#\[\s*cfg\s*\(\s*(?:test|feature\s*=\s*"test-seams")\s*\)\s*\]'
        if include_test_seams
        else r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]"
    )
    regex = re.compile(pattern)
    out: list[str] = []
    pos = 0
    while True:
        match = regex.search(clean, pos)
        if not match:
            out.append(clean[pos:])
            break
        out.append(clean[pos : match.start()])
        pos = _skip_rust_item(clean, match.end())
    return "".join(out)


def _extract_brace_block(src: str, open_brace_idx: int) -> str:
    assert src[open_brace_idx] == "{"
    depth = 1
    for m in _RUST_SCAN_RE.finditer(src, open_brace_idx + 1):
        tok = m.group("tok")
        if tok == "{":
            depth += 1
        elif tok == "}":
            depth -= 1
            if depth == 0:
                return src[open_brace_idx + 1 : m.start()]
    raise ValueError("unbalanced braces in Rust source")


def _load_production_rust_sources(repo: Path) -> dict[str, str]:
    """Load and strip comments + #[cfg(test)]/test-seams once per production .rs file."""
    test_only_modules: set[Path] = set()
    raw_by_path: list[tuple[Path, str]] = []
    for root_name in ("crates", "apps"):
        base = repo / root_name
        if not base.is_dir():
            continue
        for src_dir in sorted(base.glob("*/src")):
            if not src_dir.is_dir():
                continue
            for rs in sorted(src_dir.rglob("*.rs")):
                raw = _read_text(rs)
                raw_by_path.append((rs, raw))
                if "cfg(" in raw and "mod " in raw:
                    clean = _strip_rust_comments(raw)
                    for m in re.finditer(
                        r"#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub\s+)?mod\s+([A-Za-z0-9_]+)\s*;",
                        clean,
                    ):
                        mod_name = m.group(1)
                        test_only_modules.add((rs.parent / f"{mod_name}.rs").resolve())
                        test_only_modules.add((rs.parent / mod_name / "mod.rs").resolve())
                    for m in re.finditer(
                        r"(?:#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*#\[\s*path\s*=\s*\"([^\"]+)\"\s*\]"
                        r"|#\[\s*path\s*=\s*\"([^\"]+)\"\s*\]\s*#\[\s*cfg\s*\(\s*test\s*\)\s*\])"
                        r"\s*(?:pub\s+)?mod\s+[A-Za-z0-9_]+\s*;",
                        clean,
                    ):
                        rel_target = m.group(1) or m.group(2)
                        test_only_modules.add((rs.parent / rel_target).resolve())
    return {
        rs.relative_to(repo).as_posix(): _strip_cfg_test_items(raw, include_test_seams=True)
        for rs, raw in raw_by_path
        if rs.resolve() not in test_only_modules
    }


def _check_n01(repo: Path) -> tuple[str, str]:
    improver_path = repo / "crates/evo-core/src/improver.rs"
    strategy_path = repo / "crates/evo-core/src/strategy.rs"
    if not improver_path.is_file() or not strategy_path.is_file():
        return "fail", "missing improver.rs or strategy.rs"

    improver_src = _strip_cfg_test_items(_read_text(improver_path))
    fn_match = re.search(r"fn\s+classify_mechanism_class\b[^{]*\{", improver_src)
    if not fn_match:
        return "fail", "classify_mechanism_class not found"
    fn_body = _extract_brace_block(improver_src, fn_match.end() - 1)
    match_hdr = re.search(r"match\s+class\s*\{", fn_body)
    if not match_hdr:
        return "fail", "match class block not found in classify_mechanism_class"
    match_body = _extract_brace_block(fn_body, match_hdr.end() - 1)
    ok_arms = re.findall(r"([^,\n{}]+?)=>\s*Ok\s*\(", match_body)
    if len(ok_arms) != 1 or ok_arms[0].strip() != '"exploration_policy"':
        return "fail", f"classify_mechanism_class Ok arms drifted: {ok_arms!r}"

    strategy_src = _strip_cfg_test_items(_read_text(strategy_path))
    st_match = re.search(r"pub\s+struct\s+ElasticPolicyV1\s*\{", strategy_src)
    if not st_match:
        return "fail", "ElasticPolicyV1 not found"
    st_body = _extract_brace_block(strategy_src, st_match.end() - 1)
    fields = tuple(
        (m.group(1), m.group(2).strip())
        for m in re.finditer(r"pub\s+([A-Za-z0-9_]+)\s*:\s*([^,\n]+)\s*,?", st_body)
    )
    if fields != EXPECTED_ELASTIC_POLICY_FIELDS:
        return "fail", f"ElasticPolicyV1 fields drifted: {fields!r}"
    return "pass", "classify_mechanism_class allows only exploration_policy; ElasticPolicyV1 fields unchanged"


def _check_n02(repo: Path) -> tuple[str, str]:
    exec_path = repo / "crates/evo-engine/src/executor.rs"
    lock_path = repo / "Cargo.lock"
    if not exec_path.is_file() or not lock_path.is_file():
        return "fail", "missing executor.rs or Cargo.lock"

    exec_src = _strip_cfg_test_items(_read_text(exec_path))
    if not re.search(r'pub\s+const\s+CODE_EXECUTION\s*:\s*&str\s*=\s*"disabled"\s*;', exec_src):
        return "fail", "CODE_EXECUTION is no longer 'disabled'"

    lock_text = _read_text(lock_path)
    pkg_names = re.findall(r'(?m)^name\s*=\s*"([^"]+)"\s*$', lock_text)
    forbidden_found = sorted(
        name
        for name in set(pkg_names)
        if name in FORBIDDEN_WASM_CRATES
        or any(name.startswith(f"{bad}-") or name.startswith(f"{bad}_") for bad in FORBIDDEN_WASM_CRATES)
    )
    if forbidden_found:
        return "fail", f"forbidden WASM crates in Cargo.lock: {forbidden_found}"
    return "pass", "CODE_EXECUTION='disabled' and Cargo.lock has no wasmtime/wasmer/wasmi"


def _check_n03(repo: Path) -> tuple[str, str]:
    opt_path = repo / "crates/evo-core/src/optimization.rs"
    ss_path = repo / "reports/support-scope.json"
    if not opt_path.is_file() or not ss_path.is_file():
        return "fail", "missing optimization.rs or reports/support-scope.json"

    opt_src = _strip_cfg_test_items(_read_text(opt_path))
    en_match = re.search(r"pub\s+enum\s+ModelStage\s*\{", opt_src)
    if not en_match:
        return "fail", "ModelStage enum not found"
    en_body = _extract_brace_block(opt_src, en_match.end() - 1)
    # Strip attributes inside enum body before extracting variant identifiers.
    en_no_attrs = re.sub(r"#\[[^\]]*\]", "", en_body)
    variants = [tok.strip() for tok in en_no_attrs.split(",") if tok.strip()]
    variant_set = set(variants)
    allowed_sets = (BASE_MODEL_STAGES, BASE_MODEL_STAGES | {ALLOWED_EXTRA_MODEL_STAGE})
    if len(variants) != len(variant_set) or variant_set not in allowed_sets:
        return "fail", f"ModelStage variants drifted: {sorted(variant_set)}"

    ss = json.loads(_read_text(ss_path))
    hs_rows = ss.get("traceability", {}).get("hs_borrowings", [])
    hs05 = [row for row in hs_rows if row.get("id") == "HS05"]
    if len(hs05) != 1 or hs05[0].get("adoption") != "registered_only" or hs05[0].get("implementation_status") != "explicitly_out_of_scope":
        return "fail", f"HS05 is no longer registered_only/explicitly_out_of_scope: {hs05!r}"
    return "pass", f"ModelStage={sorted(variant_set)} and HS05 stays registered_only"


ALLOWED_STORE_POOL_OPENERS: tuple[tuple[str, str], ...] = (
    ("crates/evo-storage/src/lib.rs", "Store::open"),
    ("crates/evo-storage/src/lib.rs", "Store::open_for_restore_scrub"),
)


def _extract_brace_span(src: str, open_brace_idx: int) -> tuple[int, int]:
    """Return (open_brace_idx + 1, close_brace_idx) for the balanced `{...}` block."""
    assert src[open_brace_idx] == "{"
    depth = 1
    for m in _RUST_SCAN_RE.finditer(src, open_brace_idx + 1):
        tok = m.group("tok")
        if tok == "{":
            depth += 1
        elif tok == "}":
            depth -= 1
            if depth == 0:
                return open_brace_idx + 1, m.start()
    raise ValueError("unbalanced braces in Rust source")


def _store_method_spans(lib_src: str) -> list[tuple[int, int, str]]:
    """Return (body_start, body_end, 'Store::<method>') spans for methods inside `impl Store`."""
    spans: list[tuple[int, int, str]] = []
    for impl_match in re.finditer(r"\bimpl\s+Store\s*\{", lib_src):
        impl_start, impl_end = _extract_brace_span(lib_src, impl_match.end() - 1)
        cursor = impl_start
        while cursor < impl_end:
            fn_match = re.search(
                r"\b(?:pub(?:\s*\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z0-9_]+)\s*(?:<[^>]*>\s*)?\(",
                lib_src[cursor:impl_end],
            )
            if not fn_match:
                break
            fn_name = fn_match.group(1)
            paren_open = cursor + fn_match.end() - 1
            # Advance past balanced parameter list `(...)`.
            pdepth = 1
            after_params = None
            for pm in _RUST_PAREN_RE.finditer(lib_src, paren_open + 1, impl_end):
                tok = pm.group("tok")
                if tok == "(":
                    pdepth += 1
                elif tok == ")":
                    pdepth -= 1
                    if pdepth == 0:
                        after_params = pm.end()
                        break
            if after_params is None:
                break
            # Find function body `{` (skipping return type / where clauses; stop at `;` if bodyless).
            body_open = None
            for sm in _RUST_SCAN_RE.finditer(lib_src, after_params, impl_end):
                tok = sm.group("tok")
                if tok == "{":
                    body_open = sm.start()
                    break
                if tok == ";":
                    cursor = sm.end()
                    break
            if body_open is None:
                if cursor <= paren_open:
                    cursor = after_params
                continue
            body_start, body_end = _extract_brace_span(lib_src, body_open)
            spans.append((body_start, body_end, f"Store::{fn_name}"))
            cursor = body_end + 1
    return spans


def _check_n04(repo: Path, prod: dict[str, str]) -> tuple[str, str]:
    hits: list[tuple[tuple[str, str], bool]] = []
    direct_pools: list[str] = []
    allowed_set = frozenset(ALLOWED_STORE_POOL_OPENERS)
    for rel, src in prod.items():
        clean_src = _strip_rust_string_literals(src)
        method_spans = _store_method_spans(clean_src) if rel == "crates/evo-storage/src/lib.rs" else []
        for m in re.finditer(r"\bSqlitePoolOptions::new\s*\(\s*\)", clean_src):
            has_max_one = bool(re.match(r"\s*\.max_connections\s*\(\s*1\s*\)", clean_src[m.end() :]))
            enclosing = "<unwhitelisted>"
            for b_start, b_end, qualified in method_spans:
                if b_start <= m.start() < b_end:
                    enclosing = qualified
                    break
            hits.append(((rel, enclosing), has_max_one))
        for m in re.finditer(
            r"\bSqlite(?:Pool|Connection)::connect(?:_with|_lazy|_lazy_with)?\s*\(",
            clean_src,
        ):
            direct_pools.append(f"{rel}: {m.group(0).strip()}")

    counts: dict[tuple[str, str], int] = {site: 0 for site in ALLOWED_STORE_POOL_OPENERS}
    unwhitelisted: list[str] = []
    missing_max_one: list[str] = []
    for site, has_max_one in hits:
        if site not in allowed_set:
            unwhitelisted.append(f"{site[0]}:{site[1]}")
            continue
        counts[site] += 1
        if not has_max_one:
            missing_max_one.append(f"{site[0]}:{site[1]}")

    bad_counts = {f"{site[0]}:{site[1]}": cnt for site, cnt in counts.items() if cnt != 1}
    if unwhitelisted or missing_max_one or bad_counts:
        return (
            "fail",
            "production SqlitePoolOptions::new() whitelist invariant failed: "
            f"unwhitelisted={unwhitelisted!r} missing_max_one={missing_max_one!r} bad_counts={bad_counts!r}",
        )
    if direct_pools:
        return "fail", f"production direct SQLite pool/connection open bypasses single-connection pool: {direct_pools!r}"

    mig_dir = repo / "crates/evo-storage/migrations"
    if not mig_dir.is_dir():
        return "fail", "migrations directory missing"
    for sql_file in sorted(mig_dir.glob("*.sql")):
        prefix = sql_file.name.split("_", 1)[0]
        if not prefix.isdigit():
            return "fail", f"migration {sql_file.name} has non-numeric prefix"
        if int(prefix) <= 5:
            continue
        sql = re.sub(r"--[^\n]*", "", _read_text(sql_file))
        if re.search(
            r"\b(?:ALTER|DROP|CREATE)\s+TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?(?:main\.)?[\"`\[]?root_budgets[\"`\]]?(?=\s|\(|;|$)",
            sql,
            re.IGNORECASE,
        ):
            return "fail", f"migration {sql_file.name} modifies root_budgets"
        if re.search(r"\b(?:UPDATE|DELETE\s+FROM)\s+root_budgets\b", sql, re.IGNORECASE):
            return "fail", f"migration {sql_file.name} mutates root_budgets"
    return (
        "pass",
        "only Store::open and Store::open_for_restore_scrub call SqlitePoolOptions::new().max_connections(1) once each and no post-0005 migration modifies root_budgets",
    )


def _check_n05(repo: Path) -> tuple[str, str]:
    svc_path = repo / "crates/evo-engine/src/service.rs"
    if not svc_path.is_file():
        return "fail", "missing crates/evo-engine/src/service.rs"
    src = _strip_cfg_test_items(_read_text(svc_path))
    m = re.search(r"async\s+fn\s+projection_skills\s*\(([^)]*)\)[^{]*\{", src)
    if not m:
        return "fail", "projection_skills not found in service.rs"
    params = m.group(1)
    body = _extract_brace_block(src, m.end() - 1)
    if "goal" in params or "Prepare" in params:
        return "fail", f"projection_skills depends on goal/Prepare: ({params})"
    if re.search(r"\b(?:goal|search_tokens|search_token_set)\b", body):
        return "fail", "projection_skills body references goal or search token ranking"
    return "pass", "projection_skills is structurally independent of goal"


def _check_n06(repo: Path) -> tuple[str, str]:
    proto_path = repo / "crates/evo-core/src/model_protocol.rs"
    if not proto_path.is_file():
        return "fail", "missing model_protocol.rs"
    src = _strip_cfg_test_items(_read_text(proto_path))
    m = re.search(r"pub\s+enum\s+ModelProtocolId\s*\{", src)
    if not m:
        return "fail", "ModelProtocolId not found"
    body = re.sub(r"#\[[^\]]*\]", "", _extract_brace_block(src, m.end() - 1))
    variants = [tok.strip() for tok in body.split(",") if tok.strip()]
    if variants != ["ChatCompletionsNonstreamV1"]:
        return "fail", f"ModelProtocolId variants drifted: {variants!r}"
    return "pass", "ModelProtocolId has only ChatCompletionsNonstreamV1"


def _check_n07(repo: Path, prod: dict[str, str]) -> tuple[str, str]:
    bad_vb: list[str] = []
    bad_attached: list[str] = []
    preserve_not_claimed = frozenset({'"not_claimed"'})
    for rel, raw_src in prod.items():
        src = _strip_rust_string_literals(raw_src, preserve=preserve_not_claimed)
        # Match struct field initializers `verified_benefit: <expr>,` (skip struct field type decls `Vec<String>`).
        for m in re.finditer(r"\bverified_benefit\s*:\s*([^,}\n]+)", src):
            rhs = m.group(1).strip()
            if rhs.startswith("Vec<") or rhs.startswith("Option<"):
                continue
            if rhs not in ("Vec::new()", "vec![]"):
                bad_vb.append(f"{rel}: verified_benefit: {rhs}")
        for m in re.finditer(
            r"\.\s*verified_benefit\s*\.\s*(?:push|extend|insert|splice|append|resize|resize_with)\s*\(",
            src,
        ):
            bad_vb.append(f"{rel}: {m.group(0).strip()}")
        for m in re.finditer(r"\.\s*verified_benefit\s*=(?!=)\s*([^;\n]+)", src):
            rhs = m.group(1).strip()
            if rhs not in ("Vec::new()", "vec![]"):
                bad_vb.append(f"{rel}: .verified_benefit = {rhs}")
        for m in re.finditer(r"(?:^|[{,])\s*verified_benefit\s*(?=[,}])", src):
            bad_vb.append(f"{rel}: struct field shorthand verified_benefit")
        for m in re.finditer(r"\battached_status\s*:\s*([^,}\n]+)", src):
            rhs = m.group(1).strip()
            type_rhs = rhs.split(")", 1)[0].strip() if "(" not in rhs else rhs
            if type_rhs in ("String", "&'static str", "AttachedStatus") or type_rhs.startswith(("Option<", "&")):
                continue
            if not re.fullmatch(
                r'(?:"not_claimed"(?:\.(?:into|to_string|to_owned)\(\))?|AttachedStatus::NotClaimed)',
                rhs,
            ):
                bad_attached.append(f"{rel}: attached_status: {rhs}")
        for m in re.finditer(r"\.\s*attached_status\s*=(?!=)\s*([^;\n]+)", src):
            rhs = m.group(1).strip()
            if not re.fullmatch(
                r'(?:"not_claimed"(?:\.(?:into|to_string|to_owned)\(\))?|AttachedStatus::NotClaimed)',
                rhs,
            ):
                bad_attached.append(f"{rel}: .attached_status = {rhs}")
        for m in re.finditer(r"(?:^|[{,])\s*attached_status\s*(?=[,}])", src):
            bad_attached.append(f"{rel}: struct field shorthand attached_status")
    if bad_vb:
        return "fail", f"non-empty verified_benefit in production code: {bad_vb}"
    if bad_attached:
        return "fail", f"non-not_claimed attached_status in production code: {bad_attached}"

    mig9 = repo / "crates/evo-storage/migrations/0009_memory_substrate.sql"
    if not mig9.is_file():
        return "fail", "missing 0009_memory_substrate.sql"
    mig9_sql = " ".join(_read_text(mig9).split())
    if "attached_status TEXT NOT NULL DEFAULT 'not_claimed' CHECK(attached_status = 'not_claimed')" not in mig9_sql:
        return "fail", "0009_memory_substrate.sql weakened attached_status CHECK(attached_status = 'not_claimed')"
    return "pass", "production verified_benefit always empty and attached_status pinned to not_claimed"


def _check_n08(repo: Path) -> tuple[str, str]:
    ev_path = repo / "crates/evo-core/src/evaluation.rs"
    if not ev_path.is_file():
        return "fail", "missing crates/evo-core/src/evaluation.rs"
    src = _strip_cfg_test_items(_read_text(ev_path))
    if not re.search(r"\bconst\s+RANGE_R\s*:\s*f64\s*=\s*2\.0\s*;", src):
        return "fail", "RANGE_R is no longer 2.0"
    m = re.search(r"pub\(crate\)\s+fn\s+paired_bernstein_radius_v2\b[^{]*\{", src)
    if not m:
        return "fail", "paired_bernstein_radius_v2 not found"
    body = _extract_brace_block(src, m.end() - 1)
    fn_full = src[m.start() : m.end()] + body + "}"
    norm = " ".join(fn_full.split())
    digest = hashlib.sha256(norm.encode("utf-8")).hexdigest()
    if digest != PAIRED_BERNSTEIN_V2_SHA256:
        return "fail", f"paired_bernstein_radius_v2 digest drifted: {digest} != {PAIRED_BERNSTEIN_V2_SHA256}"
    return "pass", "RANGE_R=2.0 and paired_bernstein_radius_v2 unchanged"


def _check_n09(repo: Path) -> tuple[str, str]:
    http_path = repo / "crates/evo-http/src/lib.rs"
    mcp_path = repo / "crates/evo-mcp/src/lib.rs"
    if not http_path.is_file() or not mcp_path.is_file():
        return "fail", "missing evo-http or evo-mcp lib.rs"
    http_src = _strip_cfg_test_items(_read_text(http_path))
    mcp_src = _strip_cfg_test_items(_read_text(mcp_path))
    if not re.search(r"pub\s+const\s+MAX_HTTP_BODY_BYTES\s*:\s*usize\s*=\s*(?:64\s*\*\s*1024|65_?536)\s*;", http_src):
        return "fail", "MAX_HTTP_BODY_BYTES is no longer 64 KiB"
    if not re.search(r"pub\s+const\s+MCP_MAX_FRAME_BYTES\s*:\s*usize\s*=\s*(?:64\s*\*\s*1024|65_?536)\s*;", mcp_src):
        return "fail", "MCP_MAX_FRAME_BYTES is no longer 64 KiB"
    return "pass", "MAX_HTTP_BODY_BYTES and MCP_MAX_FRAME_BYTES both remain 64 KiB"


def _check_n10(repo: Path) -> tuple[str, str]:
    ci_path = repo / ".github/workflows/ci.yml"
    if not ci_path.is_file():
        return "fail", "missing .github/workflows/ci.yml"
    ci_text = _read_text(ci_path)
    forbidden = ("cargo-nextest", "cargo nextest", "actions/cache", "Swatinem/rust-cache")
    found = [tok for tok in forbidden if tok in ci_text]
    if found:
        return "fail", f"ci.yml contains forbidden CI refactor tool(s): {found}"
    return "pass", "ci.yml keeps single cargo test entry without nextest or build caches"


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    for m in _RUST_DELIM_RE.finditer(text):
        tok = m.group("tok")
        if not tok:
            continue
        if tok in "{[(":
            depth += 1
        elif tok in "}])":
            depth = max(0, depth - 1)
        elif tok == "," and depth == 0:
            parts.append(text[start : m.start()])
            start = m.end()
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def _resolve_caps_field_strings(expr: str, prefix: str) -> tuple[list[str] | None, str | None]:
    ident_m = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)(?:\s*\.\s*clone\s*\(\s*\))?", expr)
    if ident_m:
        var = ident_m.group(1)
        decls = list(re.finditer(rf"\blet\s+{re.escape(var)}\s*(?::[^=]+)?=\s*([^;]+);", prefix))
        if not decls:
            return None, f"unresolved binding {var!r}"
        bound_strings = re.findall(r'"([^"]+)"', decls[-1].group(1))
        if not bound_strings:
            return None, f"binding {var!r} has no string literals"
        return bound_strings, None
    strings = re.findall(r'"([^"]+)"', expr)
    if not strings:
        return None, f"expression has no string literals: {expr!r}"
    return strings, None


def _check_n11(prod: dict[str, str]) -> tuple[str, str]:
    checked = 0
    for rel, src in prod.items():
        for m in re.finditer(r"(?<!struct\s)(?<!impl\s)(?<!for\s)\bHostPrepareConfig\s*\{", src):
            block = _extract_brace_block(src, m.end() - 1)
            checked += 1
            if not re.search(r"\bcapability_level\s*:\s*CapabilityLevel::ToolOnly\b", block):
                return "fail", f"{rel}: HostPrepareConfig capability_level is not CapabilityLevel::ToolOnly"
            caps_m = re.search(r"\bhost_capabilities\s*:\s*HostCapabilities\s*\{", block)
            if not caps_m:
                return "fail", f"{rel}: HostPrepareConfig missing literal HostCapabilities"
            caps_block = _extract_brace_block(block, caps_m.end() - 1)
            if ".." in caps_block:
                return "fail", f"{rel}: HostPrepareConfig host_capabilities uses struct update syntax"
            inner = caps_block.strip()
            if inner.startswith("{") and inner.endswith("}"):
                inner = inner[1:-1]
            fields: dict[str, str] = {}
            for item in _split_top_level_commas(inner):
                if ":" in item:
                    fname, fexpr = item.split(":", 1)
                    fields[fname.strip()] = fexpr.strip()
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", item):
                    fields[item] = item
                else:
                    return "fail", f"{rel}: unsupported HostCapabilities field item: {item!r}"
            if set(fields) != {"available", "granted"}:
                return "fail", f"{rel}: HostPrepareConfig host_capabilities fields drifted: {sorted(fields)!r}"
            prefix = src[: m.start()]
            for fname in ("available", "granted"):
                strings, err = _resolve_caps_field_strings(fields[fname], prefix)
                if err is not None:
                    return "fail", f"{rel}: HostPrepareConfig host_capabilities.{fname} {err}"
                if not strings or set(strings) != {"fs_read"}:
                    return "fail", f"{rel}: HostPrepareConfig host_capabilities.{fname} drifted: {strings!r}"
        if rel.startswith(("apps/", "crates/evo-http/", "crates/evo-mcp/")):
            if re.search(r"\bCapabilityLevel::(?!ToolOnly\b)[A-Za-z0-9_]+", src):
                return "fail", f"{rel}: non-ToolOnly CapabilityLevel variant used in production"
    if checked == 0:
        return "fail", "no production HostPrepareConfig constructor found"
    return "pass", f"all {checked} production HostPrepareConfig literal(s) use ToolOnly and fs_read"


def _check_n12(prod: dict[str, str]) -> tuple[str, str]:
    blob = "\n".join(
        src for rel, src in prod.items() if rel.startswith(("apps/rsia/src/", "crates/evo-http/src/"))
    )
    missing = [name for name in REQUIRED_TOKEN_ENV_VARS if f'"{name}"' not in blob]
    if missing:
        return "fail", f"missing preserved token env var(s): {missing}"
    return "pass", "all 5 existing token environment variable names preserved"


def _extract_paren_block(src: str, open_idx: int) -> tuple[str, int]:
    depth = 0
    for m in _RUST_PAREN_RE.finditer(src, open_idx):
        tok = m.group("tok")
        if tok == "(":
            depth += 1
        elif tok == ")":
            depth -= 1
            if depth == 0:
                return src[open_idx + 1 : m.start()], m.end()
    return src[open_idx + 1 :], len(src)


_SKILL_FTS_DIRECT_SQL_RE = re.compile(
    r"\b(?:INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|UPDATE(?:\s+OR\s+\w+)?|DELETE\s+FROM|FROM)\s+[\"`\[]?skill_fts[\"`\]]?\b"
    r"|\bskill_fts\s+MATCH\b",
    re.IGNORECASE,
)


def _strip_uncalled_skill_fts_methods(src: str) -> str:
    """Remove only the two uncalled Session::replace_search_index / Session::search definitions."""
    out = src
    for fn_name in ("replace_search_index", "search"):
        pattern = re.compile(rf"pub\s+async\s+fn\s+{fn_name}\s*\([^{{]*\{{")
        m = pattern.search(out)
        if m:
            body = _extract_brace_block(out, m.end() - 1)
            end_idx = m.end() + len(body) + 1
            out = out[: m.start()] + out[end_idx:]
    return out


def _check_n13(prod: dict[str, str]) -> tuple[str, str]:
    hits: list[str] = []
    for rel, src in prod.items():
        if re.search(r"(?:\.|::)\s*replace_search_index\s*\(", src):
            hits.append(f"{rel}: replace_search_index call")
        # Session::search(&mut self, ctx, query) is async and takes two arguments;
        # ignore synchronous single-argument regex_automata Regex::search(&input).
        for m in re.finditer(r"(?:\.|::)\s*search\s*\(", src):
            args_text, after_paren = _extract_paren_block(src, m.end() - 1)
            tail = src[after_paren : after_paren + 32].lstrip()
            if "," in args_text or tail.startswith(".await"):
                hits.append(f"{rel}: .search() call")
        sql_src = _strip_uncalled_skill_fts_methods(src) if rel == "crates/evo-storage/src/lib.rs" else src
        for m in _SKILL_FTS_DIRECT_SQL_RE.finditer(sql_src):
            hits.append(f"{rel}: direct skill_fts SQL ({m.group(0).strip()})")
    if hits:
        return "fail", f"production skill_fts usage detected: {hits}"
    return "pass", "zero production calls or direct SQL against skill_fts"


def _check_n14(
    repo: Path,
    release_tag: str,
    release_notes: list[Path],
    a4_09_passed: bool,
) -> tuple[str, str]:
    ss_path = repo / "reports/support-scope.json"
    if not ss_path.is_file():
        return "fail", "missing reports/support-scope.json"
    ss = json.loads(_read_text(ss_path))
    e_scopes = ss.get("e_scopes", {})
    e15_status = e_scopes.get("E15", {}).get("status")
    e14_status = e_scopes.get("E14", {}).get("status")
    if not isinstance(e15_status, str) or e15_status.lower() in COMPLETED_STATUSES:
        return "fail", f"e_scopes.E15.status must not be completed: {e15_status!r}"
    if not isinstance(e14_status, str):
        return "fail", "e_scopes.E14.status missing"
    if not (release_tag == "rsia-v2.2" and a4_09_passed):
        if e14_status != "in_progress":
            return "fail", f"e_scopes.E14.status must remain 'in_progress' before A4-09 passes: {e14_status!r}"

    claim_files: list[Path] = []
    for folder in (repo / "reports/experiments", repo / "docs/releases"):
        if folder.is_dir():
            claim_files.extend(sorted(p for p in folder.rglob("*") if p.is_file()))
    explicit_notes = set(release_notes)
    claim_files.extend(release_notes)
    for path in claim_files:
        if not path.is_file():
            return "fail", f"release notes path does not exist: {path}"
        head = path.read_bytes()[:8192]
        if b"\x00" in head and path not in explicit_notes:
            continue
        text = _read_text(path)
        for phrase in FORBIDDEN_N14_CLAIMS:
            if phrase in text:
                return "fail", f"forbidden claim {phrase!r} found in {path}"

    for folder in (repo / "eval", repo / "reports"):
        if not folder.is_dir():
            continue
        for json_file in sorted(folder.rglob("*.json")):
            if "tests" in json_file.parts or "fixtures" in json_file.parts:
                continue
            try:
                doc = json.loads(_read_text(json_file))
            except ValueError:
                continue
            if not isinstance(doc, dict):
                continue
            schema = str(doc.get("schema") or doc.get("schema_version") or "")
            if not schema.startswith(("rsia.funnel_registration", "rsia.experiment_registration")):
                continue
            stage = str(doc.get("stage") or doc.get("phase") or "")
            if "A-2" in stage or "A-3" in stage or stage in ("a2", "a3"):
                arms = doc.get("arms", [])
                arm_names = [
                    (a.get("arm") if "arm" in a else a.get("name")) if isinstance(a, dict) else a
                    for a in arms
                ] if isinstance(arms, list) else []
                if any(
                    isinstance(name, str)
                    and (name in ("D", "evolving_improver_d") or "D" in name.split("+"))
                    for name in arm_names
                ):
                    return "fail", f"forbidden arm D in A-2/A-3 funnel registration {json_file.relative_to(repo)}"

    return "pass", f"E15.status={e15_status}, E14.status={e14_status}, 0 forbidden claims, 0 arm D in A-2/A-3 registrations"


def _check_n15(repo: Path) -> tuple[str, str]:
    schema_path = repo / "docs/phase2/norms/n6-control-plane/schemas/model-routing-policy.v1.schema.json"
    routing_path = repo / "crates/evo-core/src/routing.rs"
    router_path = repo / "crates/evo-engine/src/stage_router.rs"
    for p in (schema_path, routing_path, router_path):
        if not p.is_file():
            return "fail", f"missing {p.relative_to(repo)}"

    schema_text = _read_text(schema_path)
    if '"fallbacks"' in schema_text or '"fallback_on"' in schema_text:
        return "fail", "model-routing-policy.v1.schema.json contains fallbacks/fallback_on"

    routing_src = _strip_cfg_test_items(_read_text(routing_path))
    if re.search(r"\b(?:fallbacks|fallback_on)\b", routing_src):
        return "fail", "routing.rs references fallbacks/fallback_on in production code"
    if not re.search(
        r'closed\s*\(\s*policy\s*,\s*&\[\s*"schema"\s*,\s*"namespace"\s*,\s*"sampling_profile"\s*,\s*"stages"\s*,?\s*\]\s*,?\s*\)',
        routing_src,
    ):
        return "fail", "routing.rs no longer enforces closed 4-key RoutingPolicy top-level object"

    router_src = _strip_cfg_test_items(_read_text(router_path))
    if re.search(r"\b(?:fallbacks|fallback_on)\b", router_src):
        return "fail", "stage_router.rs references fallbacks/fallback_on"
    return "pass", "ModelRoutingPolicyV1 schema and StageBrokerRouter have no automatic fallback"


def _check_n16() -> tuple[str, str]:
    return "withdrawn", "withdrawn by plan2:AM-45, plan2:D-32; number retained"


def _check_n17(repo: Path) -> tuple[str, str]:
    reg_path = repo / "crates/evo-core/src/management_registry.rs"
    findings_path = repo / "crates/evo-bridge/src/findings.rs"
    if not reg_path.is_file() or not findings_path.is_file():
        return "fail", "missing management_registry.rs or findings.rs"

    reg_src = _strip_cfg_test_items(_read_text(reg_path))
    op2_m = re.search(r"macro_rules!\s+op2\s*\{", reg_src)
    if not op2_m:
        return "fail", "op2! macro not found in management_registry.rs"
    op2_body = _extract_brace_block(reg_src, op2_m.end() - 1)
    if "paid: PaidPolicy::Never" not in op2_body:
        return "fail", "op2! macro no longer pins paid: PaidPolicy::Never"

    for op_name in ("view.findings.list", "findings.ack"):
        via_op2 = re.search(rf'op2!\s*\(\s*"{re.escape(op_name)}"', reg_src)
        via_op_never = re.search(
            rf'op!\s*\(\s*"{re.escape(op_name)}"[^;]*?PaidPolicy::Never', reg_src, re.DOTALL
        )
        if not via_op2 and not via_op_never:
            return "fail", f"{op_name} is not registered with PaidPolicy::Never"

    findings_src = _strip_cfg_test_items(_read_text(findings_path))
    routes = sorted(set(re.findall(r'"(/v1/[^"]+)"', findings_src)))
    if routes != ["/v1/manage/view.findings.list"]:
        return "fail", f"findings.rs calls unexpected HTTP route(s): {routes!r}"
    return "pass", "view.findings.list & findings.ack PaidPolicy::Never; findings client calls only view.findings.list"


def _check_n18(prod: dict[str, str], release_tag: str) -> tuple[str, str]:
    if release_tag == "rsia-v2.0-memory":
        return "deferred", "deferred until rsia-v2.1-evolved (plan2:D-61, plan2:A2-19)"

    joined = "\n".join(
        src for rel, src in prod.items() if rel.startswith(("crates/evo-engine/src/", "apps/rsia/src/"))
    )
    missing: list[str] = []
    if "dev_channel_forbidden_formal_instance" not in joined:
        missing.append("dev_channel_forbidden_formal_instance guard")
    if "dev_channel_unverified" not in joined:
        missing.append("dev_channel_unverified limitation")
    if "approval_material_mismatch" not in joined or "expected_report_digest" not in joined:
        missing.append("formal Approve report_digest rejection")
    if missing:
        return "fail", f"missing N-18 enforcement for {release_tag}: {', '.join(missing)}"
    return "pass", "formal instance dev-channel block, dev_channel_unverified limitation, and formal report_digest guard present"


def _check_n19(repo: Path, prod: dict[str, str]) -> tuple[str, str]:
    # 1. CLI/bridge/evolve sources must not invoke consolidation.trigger
    for rel, src in prod.items():
        if (
            "evolve" in Path(rel).name
            or rel.startswith(("apps/rsia/src/", "crates/evo-bridge/src/"))
        ) and "consolidation.trigger" in src:
            return "fail", f"{rel} contains forbidden consolidation.trigger"

    # 2. view.findings.list kinds must not include environment_drift
    fk_path = repo / "docs/phase2/norms/n7-views-findings/findings-kinds.json"
    if not fk_path.is_file():
        return "fail", "missing findings-kinds.json"
    fk = json.loads(_read_text(fk_path))
    kinds = [entry["kind"] if isinstance(entry, dict) else entry for entry in fk.get("kinds", [])]
    if "environment_drift" in kinds:
        return "fail", "findings-kinds.json contains forbidden environment_drift kind"

    findings_src = prod.get("crates/evo-bridge/src/findings.rs", "")
    if "environment_drift" in findings_src:
        return "fail", "findings.rs contains forbidden environment_drift"

    # 3. monitoring.environment.record must stay unwired in dispatch.rs
    dispatch_src = prod.get("crates/evo-engine/src/dispatch.rs")
    if dispatch_src is None:
        return "fail", "missing crates/evo-engine/src/dispatch.rs"
    if '"monitoring.environment.record"' in dispatch_src:
        return "fail", "dispatch.rs wires forbidden monitoring.environment.record"

    return "pass", "no evolve consolidation.trigger, no environment_drift finding kind, monitoring.environment.record unwired"


def validate_report_items(items: list[dict[str, str]], release_tag: str) -> tuple[bool, list[str]]:
    """Enforce exact N-01..N-19 set, N-16 withdrawn, and strict N-18-only/v2.0-only deferred rule."""
    errors: list[str] = []
    if release_tag not in RELEASE_TAGS:
        errors.append(f"unknown release tag: {release_tag}")
    ids = tuple(item.get("id") for item in items)
    if ids != ALL_IDS:
        errors.append(f"item id list mismatch: {ids!r}")
    for item in items:
        item_id = item.get("id")
        status = item.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{item_id}: invalid status {status!r}")
        if item_id == "N-16" and status != "withdrawn":
            errors.append(f"N-16 must have status 'withdrawn', got {status!r}")
        if item_id != "N-16" and status == "withdrawn":
            errors.append(f"{item_id} must not have status 'withdrawn'")
        if status == "deferred":
            if item_id != "N-18" or release_tag != "rsia-v2.0-memory":
                errors.append(f"{item_id}: 'deferred' is allowed only for N-18 on rsia-v2.0-memory")
        if status == "fail":
            errors.append(f"{item_id}: {item.get('detail', 'failed')}")
    return len(errors) == 0, errors


def evaluate_repo(
    repo: Path,
    release_tag: str,
    *,
    release_notes: list[Path] | None = None,
    a4_09_passed: bool = False,
) -> dict[str, object]:
    notes = list(release_notes or [])
    prod = _load_production_rust_sources(repo)
    checks: list[tuple[str, tuple[str, str]]] = [
        ("N-01", _check_n01(repo)),
        ("N-02", _check_n02(repo)),
        ("N-03", _check_n03(repo)),
        ("N-04", _check_n04(repo, prod)),
        ("N-05", _check_n05(repo)),
        ("N-06", _check_n06(repo)),
        ("N-07", _check_n07(repo, prod)),
        ("N-08", _check_n08(repo)),
        ("N-09", _check_n09(repo)),
        ("N-10", _check_n10(repo)),
        ("N-11", _check_n11(prod)),
        ("N-12", _check_n12(prod)),
        ("N-13", _check_n13(prod)),
        ("N-14", _check_n14(repo, release_tag, notes, a4_09_passed)),
        ("N-15", _check_n15(repo)),
        ("N-16", _check_n16()),
        ("N-17", _check_n17(repo)),
        ("N-18", _check_n18(prod, release_tag)),
        ("N-19", _check_n19(repo, prod)),
    ]
    items = [{"id": item_id, "status": status, "detail": detail} for item_id, (status, detail) in checks]
    ok, errors = validate_report_items(items, release_tag)
    return {
        "schema_version": SCHEMA_VERSION,
        "release_tag": release_tag,
        "overall_ok": ok,
        "errors": errors,
        "items": items,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--release-tag", choices=RELEASE_TAGS, default="rsia-v2.0-memory")
    parser.add_argument("--release-notes", action="append", type=Path, default=[])
    parser.add_argument("--a4-09-passed", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.a4_09_passed and args.release_tag != "rsia-v2.2":
        print("NON_GOALS_ARGS_ERROR: --a4-09-passed is valid only with --release-tag rsia-v2.2", file=sys.stderr)
        return 2

    report = evaluate_repo(
        args.repo_root,
        args.release_tag,
        release_notes=args.release_notes,
        a4_09_passed=args.a4_09_passed,
    )
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for item in report["items"]:
            print(f"{item['id']}: {item['status']} -- {item['detail']}")
        if report["overall_ok"]:
            passed = sum(1 for x in report["items"] if x["status"] == "pass")
            withdrawn = sum(1 for x in report["items"] if x["status"] == "withdrawn")
            deferred = sum(1 for x in report["items"] if x["status"] == "deferred")
            print(
                f"NON_GOALS_OK release_tag={args.release_tag} passed={passed} withdrawn={withdrawn} deferred={deferred}"
            )
        else:
            failed = [x["id"] for x in report["items"] if x["status"] == "fail"]
            print(f"NON_GOALS_FAIL release_tag={args.release_tag} failed={','.join(failed)}", file=sys.stderr)
    return 0 if report["overall_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
