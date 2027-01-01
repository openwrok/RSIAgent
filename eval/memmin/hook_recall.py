#!/usr/bin/env python3
"""Shared prompt-recall hook installed identically for both Gate 0 arms (plan2:D-85, plan2:LC-02a).

Invoked from the shared `hooks.json` at the start of every subtask session in
BOTH `no_mem_matched` (Arm A) and `mem_min` (Arm B). Reads the sandbox's 0600
Agent token file, queries `POST /v1/tools/prepare` on the fixed loopback arm
port (bypassing ambient HTTP_PROXY/HTTPS_PROXY), strictly verifies any returned
`<rsia_memory_context watermark="rsia-derived:<sha256>">` block, and writes it
to stdout (printing nothing when `memory_context` is null).
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import urllib.error
import urllib.request

WATERMARK_PREFIX = "rsia-derived:"
_LOWER_HEX_CHARS = frozenset("0123456789abcdef")
_NO_ENV_PROXY_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _validate_watermarked_memory_block(block: str) -> bool:
    open_prefix = f'<rsia_memory_context watermark="{WATERMARK_PREFIX}'
    close_tag = "</rsia_memory_context>"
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
    return hashlib.sha256(inner.encode("utf-8")).hexdigest() == digest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Gate 0 shared prompt-recall hook for Mem-Min / No-Mem-Matched (plan2:D-85)."
    )
    parser.add_argument("--endpoint", required=True, help="Loopback arm surrogate base URL.")
    parser.add_argument("--token-file", type=Path, required=True, help="0600 Agent token file.")
    parser.add_argument("--request-key", required=True, help="Unique idempotency request_key.")
    parser.add_argument("--goal", default=None, help="Subtask prompt text.")
    parser.add_argument("--goal-file", type=Path, default=None, help="File containing prompt text.")
    args = parser.parse_args(argv)

    token = args.token_file.read_text(encoding="utf-8").strip()
    if not token:
        print("hook_recall: empty agent token", file=sys.stderr)
        return 1

    if args.goal is not None:
        goal = args.goal
    elif args.goal_file is not None:
        goal = args.goal_file.read_text(encoding="utf-8")
    else:
        raw_stdin = sys.stdin.read()
        try:
            parsed = json.loads(raw_stdin)
            goal = str(parsed.get("prompt") or parsed.get("goal") or "")
        except ValueError:
            goal = raw_stdin

    payload = json.dumps(
        {
            "request_key": args.request_key,
            "goal": goal,
            "capabilities": ["fs_read"],
        },
        ensure_ascii=False,
    ).encode("utf-8")

    req = urllib.request.Request(
        f"{args.endpoint.rstrip('/')}/v1/tools/prepare",
        data=payload,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with _NO_ENV_PROXY_OPENER.open(req, timeout=30) as resp:
            if int(resp.status) != 200:
                print(f"hook_recall: unexpected HTTP {resp.status}", file=sys.stderr)
                return 1
            body = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        try:
            detail = err.read().decode("utf-8", errors="replace")
        finally:
            err.close()
        print(f"hook_recall: HTTP {err.code}: {detail}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"hook_recall: transport error: {exc}", file=sys.stderr)
        return 1

    if not isinstance(body, dict) or not isinstance(body.get("run"), dict):
        print("hook_recall: response missing real RSIA run object", file=sys.stderr)
        return 1

    mem_ctx = body.get("memory_context")
    if mem_ctx is None:
        return 0
    if not isinstance(mem_ctx, dict) or not isinstance(mem_ctx.get("text"), str):
        print("hook_recall: malformed memory_context payload", file=sys.stderr)
        return 1
    text = mem_ctx["text"]
    if not _validate_watermarked_memory_block(text):
        print("hook_recall: invalid memory_context watermark digest", file=sys.stderr)
        return 1
    sys.stdout.write(text)
    if not text.endswith("\n"):
        sys.stdout.write("\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
