# Cursor Host Adapter (Optional, Read-Only Recall) (`plan2:P2-8`, `plan2:AM-24`, `plan2:D-115`, `plan2:UV-21`)

- **Tier**: Optional host tool (`plan2:D-96`, `plan2:A2-27`).
- **Official Documentation Provenance**:
  - Cursor MCP documentation: `https://cursor.com/docs/context/mcp`
  - Cursor Hooks documentation: `https://cursor.com/docs/agent/hooks` (`version: 1`, `sessionStart`, snake_case `additional_context` stdout JSON; checked `2027-01-01`).
- **Capability Statement**: **Read-only recall only (write capture is not supported or verified).**
- **Live Verification Status**: Pending live-host testing (`plan2:UV-21`, `plan2:A2-27`).

## Hook Configuration & No-Prompt Recall Semantics

- `sessionStart`: invokes `rsia recall --tool cursor --part all ...` inside `"version": 1` hooks JSON.
- Because `sessionStart` has no user prompt, `rsia recall --tool cursor` sends `memory.mode = "recent"` and `goal = "session_start"` (`plan2:D-115`).
- Stdout envelope: `{"additional_context":"<context>"}` (snake_case per Cursor Hooks documentation) when non-empty; empty stdout when empty or on error.
- Write hooks (`--host-token-file`) are explicitly refused closed (`hooks_format_not_available`, exit code 1) in `mcp_config::render_hooks`, and `rsia capture --tool cursor --phase event` refuses closed with `payload_schema_changed`.

## Files

- `mcp.json`: standard `mcpServers.rsiagent` fragment matching `conformance-vectors/mcp-config/cursor.mcp.json`.
- `hooks.read-only.json`: Cursor `version: 1` `sessionStart` read-only recall snippet rendered by `mcp_config::render_hooks`.
- `samples/session-start.json`: synthetic `sessionStart` recall input sample (synthetic, not captured from a real host).
