"""External JSONL store, deterministic extractor, echo stripper, and BM25Plus ranker for Mem-Min.

Python 3.12 standard library only. Implements plan2:D-32, plan2:D-66,
plan2:D-85, plan2:AM-32, and plan2:LC-02a:
  - External JSONL storage (0600 permissions) strictly outside the agent sandbox.
  - Echo stripping of valid `<rsia_memory_context>`, `<rsia_skill_context>`, and
    `<rsia_notice>` blocks before extraction so echoed memory is never re-stored.
  - Deterministic structured extraction (zero LLM calls).
  - BM25Plus (k1=1.2, b=0.75, delta=1.0) scoring with recency tie-break
    (descending seq), Top-5 selection, and strict <= 4 KiB UTF-8 byte cap.
  - Spec watermark wrapper `<rsia_memory_context watermark="rsia-derived:<sha256>">`
    computed live over the exact UTF-8 bytes between opening `>` and closing tag.
"""
from __future__ import annotations

from collections import Counter
import hashlib
import html
import json
import math
import os
from pathlib import Path
import re
import threading
import unicodedata
from typing import Any

WATERMARK_PREFIX = "rsia-derived:"
ALLOWED_WATERMARK_TAGS = frozenset(
    {"rsia_memory_context", "rsia_skill_context", "rsia_notice"}
)
_ECHO_LEAK_MARKERS = (
    "<rsia_memory_context",
    "</rsia_memory_context",
    "<rsia_skill_context",
    "</rsia_skill_context",
    "<rsia_notice",
    "</rsia_notice",
    WATERMARK_PREFIX,
    "<item>",
    "</item>",
)
_SUBTASK_PREFIX_RE = re.compile(r"\[s\d+\]", re.ASCII)
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")
_ASCII_WORD_RE = re.compile(r"[A-Za-z0-9_]+")
_MAX_RECORD_TEXT_BYTES = 1_536
DEFAULT_MAX_ITEMS = 5
DEFAULT_MAX_BYTES = 4_096
BM25_K1 = 1.2
BM25_B = 0.75
BM25_DELTA = 1.0


def format_watermarked_memory_context(items: list[str]) -> dict[str, Any] | None:
    """Wrap non-empty items in `<rsia_memory_context watermark="rsia-derived:<sha256>">`."""
    if not items:
        return None
    body = "\n".join(f"<item>{item}</item>" for item in items)
    inner = f"\n{body}\n"
    inner_bytes = inner.encode("utf-8")
    digest = hashlib.sha256(inner_bytes).hexdigest()
    text = f'<rsia_memory_context watermark="{WATERMARK_PREFIX}{digest}">{inner}</rsia_memory_context>'
    return {
        "text": text,
        "sha256": digest,
        "bytes": len(inner_bytes),
    }


def validate_watermarked_block(block: str, tag_name: str = "rsia_memory_context") -> bool:
    """Return True iff the entire string is one byte-exact valid watermarked block."""
    if tag_name not in ALLOWED_WATERMARK_TAGS:
        return False
    open_prefix = f'<{tag_name} watermark="{WATERMARK_PREFIX}'
    close_tag = f"</{tag_name}>"
    if not block.startswith(open_prefix) or not block.endswith(close_tag):
        return False
    digest_start = len(open_prefix)
    digest_end = digest_start + 64
    if len(block) < digest_end + 2 + len(close_tag):
        return False
    if block[digest_end : digest_end + 2] != '">':
        return False
    digest = block[digest_start:digest_end]
    if not all(ch in _LOWER_HEX_CHARS for ch in digest):
        return False
    inner = block[digest_end + 2 : len(block) - len(close_tag)]
    actual = hashlib.sha256(inner.encode("utf-8")).hexdigest()
    return actual == digest


def _find_valid_wrappers(text: str) -> list[tuple[int, int]]:
    """Find disjoint (start, end) character spans of strictly valid watermarked blocks."""
    spans: list[tuple[int, int]] = []
    pos = 0
    n = len(text)
    while pos < n:
        lt = text.find("<", pos)
        if lt < 0:
            break
        matched = False
        for tag_name in ("rsia_memory_context", "rsia_skill_context", "rsia_notice"):
            open_prefix = f'<{tag_name} watermark="{WATERMARK_PREFIX}'
            if not text.startswith(open_prefix, lt):
                continue
            digest_start = lt + len(open_prefix)
            digest_end = digest_start + 64
            if digest_end + 2 <= n and text[digest_end : digest_end + 2] == '">':
                digest = text[digest_start:digest_end]
                if all(ch in _LOWER_HEX_CHARS for ch in digest):
                    close_tag = f"</{tag_name}>"
                    body_start = digest_end + 2
                    close_idx = text.find(close_tag, body_start)
                    if close_idx >= 0:
                        inner = text[body_start:close_idx]
                        if hashlib.sha256(inner.encode("utf-8")).hexdigest() == digest:
                            end_idx = close_idx + len(close_tag)
                            spans.append((lt, end_idx))
                            pos = end_idx
                            matched = True
                            break
        if not matched:
            pos = lt + 1
    return spans


def strip_echo_watermarks(text: str) -> str:
    """Strip valid watermarked blocks and discard any residual wrapper tags (plan2:AM-32)."""
    spans = _find_valid_wrappers(text)
    if spans:
        out_parts: list[str] = []
        cursor = 0
        for start, end in spans:
            out_parts.append(text[cursor:start])
            cursor = end
        out_parts.append(text[cursor:])
        cleaned = "".join(out_parts)
    else:
        cleaned = text

    # Residual check on NFKC-folded text: truncate from any remaining wrapper tag start.
    folded = unicodedata.normalize("NFKC", cleaned).lower()
    earliest: int | None = None
    for marker in (
        "<rsia_memory_context",
        "</rsia_memory_context",
        "<rsia_skill_context",
        "</rsia_skill_context",
        "<rsia_notice",
        "</rsia_notice",
    ):
        idx = folded.find(marker)
        if idx >= 0 and (earliest is None or idx < earliest):
            earliest = idx
    if earliest is not None:
        # Map cleanly by scanning original lines containing residual tags.
        safe_lines: list[str] = []
        for line in cleaned.splitlines():
            lf = unicodedata.normalize("NFKC", line).lower()
            if any(
                m in lf
                for m in (
                    "<rsia_memory_context",
                    "</rsia_memory_context",
                    "<rsia_skill_context",
                    "</rsia_skill_context",
                    "<rsia_notice",
                    "</rsia_notice",
                )
            ):
                break
            safe_lines.append(line)
        return "\n".join(safe_lines)
    return cleaned


def _is_cjk(ch: str) -> bool:
    code = ord(ch)
    return (
        0x4E00 <= code <= 0x9FFF
        or 0x3400 <= code <= 0x4DBF
        or 0x20000 <= code <= 0x2A6DF
        or 0xF900 <= code <= 0xFAFF
    )


def tokenize_memory_v1(text: str) -> list[str]:
    """Tokenize into lowercased ASCII words and CJK unigrams + adjacent bigrams."""
    tokens: list[str] = []
    idx = 0
    n = len(text)
    while idx < n:
        ch = text[idx]
        if ch.isascii() and (ch.isalnum() or ch == "_"):
            m = _ASCII_WORD_RE.match(text, idx)
            assert m is not None
            tokens.append(m.group(0).lower())
            idx = m.end()
        elif _is_cjk(ch):
            start = idx
            while idx < n and _is_cjk(text[idx]):
                idx += 1
            run = text[start:idx]
            for c in run:
                tokens.append(c)
            for j in range(len(run) - 1):
                tokens.append(run[j : j + 2])
        else:
            idx += 1
    return tokens


def _sanitize_xml_text(line: str) -> str:
    return (
        line.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def extract_deterministic_facts(transcript: str, *, subtask_id: str) -> list[str]:
    """Deterministically extract bounded factual records after echo stripping."""
    cleaned = strip_echo_watermarks(transcript)
    facts: list[str] = []
    seen: set[str] = set()
    for raw_line in cleaned.splitlines():
        line = " ".join(raw_line.strip().split())
        if not line:
            continue
        # Drop pure harness framing prefixes while keeping actual content.
        encoded = line.encode("utf-8")
        if len(encoded) > _MAX_RECORD_TEXT_BYTES:
            line = encoded[:_MAX_RECORD_TEXT_BYTES].decode("utf-8", errors="ignore").rstrip()
        if not line:
            continue
        key = line.lower()
        if key in seen:
            continue
        seen.add(key)
        facts.append(f"[{subtask_id}] {_sanitize_xml_text(line)}")
    return facts


def count_jsonl_echo_leaks(jsonl_path: Path) -> int:
    """Count echoed watermark/wrapper or cross-subtask record leaks in an external Mem-Min JSONL file.

    Unescapes XML entities (`&lt;`, `&gt;`, `&amp;`) before scanning so records
    sanitized by `_sanitize_xml_text` cannot hide leaked `<rsia_memory_context>`,
    `<rsia_skill_context>`, `<rsia_notice>`, `rsia-derived:`, `<item>` tags, or
    re-ingested earlier-subtask `[sN]` prefixes inside a later subtask's rows.
    """
    path = Path(jsonl_path)
    if not path.is_file():
        return 0
    leaks = 0
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line:
            continue
        obj = json.loads(line)
        if not isinstance(obj, dict):
            continue
        text = obj.get("text")
        if not isinstance(text, str):
            continue
        subtask_id = str(obj.get("subtask_id") or "")
        unescaped = html.unescape(text)
        raw_folded = unicodedata.normalize("NFKC", text).lower()
        unesc_folded = unicodedata.normalize("NFKC", unescaped).lower()
        row_leaks = 0
        for marker in _ECHO_LEAK_MARKERS:
            hits = max(raw_folded.count(marker), unesc_folded.count(marker))
            row_leaks += hits
        expected_prefix = f"[{subtask_id}] " if subtask_id else ""
        for candidate in (text, unescaped):
            remainder = (
                candidate[len(expected_prefix) :]
                if expected_prefix and candidate.startswith(expected_prefix)
                else candidate
            )
            if _SUBTASK_PREFIX_RE.search(remainder):
                row_leaks += 1
                break
        leaks += row_leaks
    return leaks


class MemMinStore:
    """Append-only external JSONL memory store with BM25Plus retrieval."""

    def __init__(self, jsonl_path: Path) -> None:
        self.jsonl_path = Path(jsonl_path).resolve()
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._records: list[dict[str, Any]] = []
        self._load_existing()

    def _load_existing(self) -> None:
        if not self.jsonl_path.is_file():
            return
        for raw_line in self.jsonl_path.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            obj = json.loads(raw_line)
            if isinstance(obj, dict) and isinstance(obj.get("text"), str):
                self._records.append(obj)

    def _append_row_0600(self, row: dict[str, Any]) -> None:
        payload = (json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
        fd = os.open(
            os.fsencode(str(self.jsonl_path)),
            os.O_WRONLY | os.O_CREAT | os.O_APPEND,
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)

    @property
    def record_count(self) -> int:
        with self._lock:
            return len(self._records)

    def ingest_transcript(self, arm_run_id: str, subtask_id: str, transcript: str) -> int:
        """Strip echoed watermarks, extract deterministic facts, and append to JSONL."""
        facts = extract_deterministic_facts(transcript, subtask_id=subtask_id)
        if not facts:
            return 0
        added = 0
        with self._lock:
            existing_texts = {r["text"] for r in self._records}
            for fact in facts:
                if fact in existing_texts:
                    continue
                seq = len(self._records) + 1
                tokens = tokenize_memory_v1(fact)
                row = {
                    "record_id": f"mm-{seq:06d}",
                    "seq": seq,
                    "arm_run_id": str(arm_run_id),
                    "subtask_id": str(subtask_id),
                    "text": fact,
                    "tokens": tokens,
                    "doc_len": len(tokens),
                }
                self._append_row_0600(row)
                self._records.append(row)
                existing_texts.add(fact)
                added += 1
        return added

    def recall(
        self,
        query: str,
        *,
        max_items: int = DEFAULT_MAX_ITEMS,
        max_bytes: int = DEFAULT_MAX_BYTES,
    ) -> dict[str, Any] | None:
        """Retrieve Top-K records via BM25Plus (k1=1.2, b=0.75, delta=1.0) with recency tie-break."""
        with self._lock:
            records = list(self._records)
        if not records:
            return None

        n_docs = len(records)
        doc_tfs = [Counter(r.get("tokens") or ()) for r in records]
        doc_lens = [int(r.get("doc_len") or len(r.get("tokens") or ())) for r in records]
        avgdl = sum(doc_lens) / n_docs if n_docs > 0 else 1.0
        if avgdl <= 0.0:
            avgdl = 1.0

        df: Counter[str] = Counter()
        for tf in doc_tfs:
            for tok in tf:
                df[tok] += 1

        q_tokens = tokenize_memory_v1(query)
        scored: list[tuple[float, int, dict[str, Any]]] = []
        for idx, rec in enumerate(records):
            tf = doc_tfs[idx]
            dl = doc_lens[idx]
            score = 0.0
            for qt in q_tokens:
                freq = tf.get(qt, 0)
                if freq <= 0:
                    continue
                doc_freq = df.get(qt, 0)
                idf = math.log((n_docs + 1.0) / (doc_freq + 0.5))
                denom = freq + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / avgdl))
                score += idf * (((freq * (BM25_K1 + 1.0)) / denom) + BM25_DELTA)
            scored.append((score, int(rec["seq"]), rec))

        # Higher BM25Plus score first; ties broken strictly by recency (higher seq first).
        scored.sort(key=lambda entry: (-entry[0], -entry[1]))

        selected_texts: list[str] = []
        selected_ids: list[str] = []
        for _score, _seq, rec in scored:
            if len(selected_texts) >= max_items:
                break
            candidate_texts = [*selected_texts, str(rec["text"])]
            formatted = format_watermarked_memory_context(candidate_texts)
            if formatted is not None and formatted["bytes"] <= max_bytes:
                selected_texts = candidate_texts
                selected_ids.append(str(rec["record_id"]))

        if not selected_texts:
            # If even the single top record exceeds max_bytes, truncate it safely so <= max_bytes holds.
            top_rec = scored[0][2]
            overhead = len(b"\n<item></item>\n")
            budget = max(1, max_bytes - overhead)
            trimmed = str(top_rec["text"]).encode("utf-8")[:budget].decode("utf-8", errors="ignore")
            if not trimmed:
                return None
            selected_texts = [trimmed]
            selected_ids = [str(top_rec["record_id"])]

        result = format_watermarked_memory_context(selected_texts)
        assert result is not None
        result["delivered_ids"] = selected_ids
        return result
