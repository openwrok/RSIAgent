# Gemini CLI Host Adapter (Optional, Read-Only Recall) (`plan2:P2-8`, `plan2:AM-24`, `plan2:D-115`)

- **Tier**: Optional host tool (`plan2:D-96`, `plan2:A2-27`).
- **Official Documentation Provenance**:
  - Google Gemini CLI MCP server documentation: `https://geminicli.com/docs/tools/mcp-server/`
  - Google Gemini CLI Hooks documentation: `https://geminicli.com/docs/hooks/` (spec baseline `v0.74.1`, checked `2027-01-01`).
- **Capability Statement**: **Read-only recall only (write capture is not supported or verified).**
- **Live Verification Status**: Recall hook verified at baseline `v0.74.1`; formal `reports/host-support/gemini-cli.json` (`plan2:A2-27`) pending live-host recording.

## Hook Configuration & Fail-Closed Write Rejection

- `BeforeAgent`: invokes `rsia recall --tool gemini-cli --part all ...` with `"name": "rsiagent-recall"` and `"timeout": 5000` (Gemini CLI measures hook timeouts in **milliseconds**, not seconds).
- Stdout envelope: `{"hookSpecificOutput":{"hookEventName":"BeforeAgent","additionalContext":"<context>"}}` when non-empty; empty stdout on no content or failure.
- Write hooks (`--host-token-file`) are explicitly refused closed (`hooks_format_not_available`, exit code 1) in `mcp_config::render_hooks`, and `rsia capture --tool gemini-cli --phase event` refuses closed with `payload_schema_changed`.

## Files

- `mcp.json`: standard `mcpServers.rsiagent` fragment matching `conformance-vectors/mcp-config/gemini-cli.mcp.json`.
- `hooks.read-only.json`: Gemini CLI `BeforeAgent` read-only recall snippet rendered by `mcp_config::render_hooks`.
- `samples/before-agent.json`: synthetic `BeforeAgent` recall input sample (synthetic, not captured from a real host).
