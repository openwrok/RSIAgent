"""Mem-Min surrogate service, JSONL BM25Plus store, shared recall hook, and MCP stdio proxy.

Python 3.12 standard library only. Covers plan2:D-32, plan2:D-66, plan2:D-85,
plan2:AM-32, and plan2:LC-02a.
"""
from __future__ import annotations

from eval.memmin import hook_recall, mcp_stdio, rsia_backend, server, store

__all__ = [
    "hook_recall",
    "mcp_stdio",
    "rsia_backend",
    "server",
    "store",
]
