# pi Host Adapter Extension (`plan2:P2-8`, `plan2:D-96`, `plan2:D-109`, `plan2:D-115`, `plan2:UV-25`, `plan2:A2-29`)

- **Tier**: Required host tool (`plan2:D-96`, `plan2:D-109`).
- **Official Documentation & Package Provenance**:
  - `@earendil-works/pi-coding-agent` version `1.11.0` (`github.com/earendil-works/pi`, `packages/coding-agent/src/core/extensions/types.ts`, checked `2027-01-01`).
  - MCP configuration schema: `https://pi.dev/schemas/mcp.schema.json` (`mcp-config-schema.ts`).
- **Live Verification Status**: Extension event names checked against `@earendil-works/pi-coding-agent` `1.11.0` type definitions; live-host verification (`plan2:UV-25`, `plan2:A2-29`, including whether the tested version bundles an MCP client) remains pending live-machine testing. Current unverified capability boundary: read-only recall until live write verification is recorded.

## Extension Event Set (`plan2:UV-25`) & `rsia` Bridge Contract

pi integrates via an extension module (`extension.mjs`) rather than a static shell-hook JSON file; `rsia mcp-config --tool pi --part hooks` therefore refuses closed with `hooks_format_not_available` (exit code 1).

1. **`before_agent_start`**:
   - On the first `before_agent_start` of each `sessionId` (when `hostTokenFile` is configured), invokes `rsia capture --tool pi` with `rsia.hook_event.v1` `event: "session_start"` once before recall (`plan2:RV-77`, `plan2:D-115`).
   - Invokes `rsia recall --tool pi --part all` with `rsia.hook_input.v1` (`event: "user_prompt"`). When stdout is non-empty, appends it to `event.systemPrompt` and returns `{ systemPrompt }`.
   - `rsia recall --tool pi` also converts native `@earendil-works/pi-coding-agent` `before_agent_start` and `session_compact` JSON payloads internally to `rsia.hook_input.v1` semantics (`plan2:D-115`).
   - If the tested pi version has no built-in MCP client, recall runs directly through this extension (`tools_listed: null` in `plan2:A2-29`).
2. **`tool_result`**:
   - Maps tool names via `tool-class-map.json` / `PI_TOOL_CLASS_MAP` (`bash` -> `exec`; `read` -> `read`; `edit`, `write` -> `edit`; `grep`, `find`, `ls` -> `search`; all others -> `other`).
   - Emits `rsia.hook_event.v1` (`event: "tool_result"`) to `rsia capture --tool pi` (no `--phase` required; `rsia capture --tool pi` also accepts native `1.11.0` `tool_result` JSON directly). When multiple `--scope` values are configured (`RSIA_SCOPES` / `options.scopes`), recall passes all scopes while capture omits `--scope` (falling back to project-derived scope) and emits a one-time notice on `stderr` upon the first capture call.
   - Threshold flush (`plan2:D-96`, `plan2:D-115`): pi does not use a turn-end `flush` hook; after appending to the local buffer, `rsia capture --tool pi` checks the 1,500-event / 1 MiB threshold and uploads one batch if reached without updating any turn-end checkpoint (offline when below threshold).
3. **`session_compact`**:
   - Emits `rsia.hook_event.v1` `event: "pre_compact"` to `rsia capture --tool pi` (offline) and `rsia.hook_input.v1` `event: "post_compact"` to `rsia recall --tool pi --part all` (offline compaction counter increment).
4. **`session_shutdown`**:
   - Emits `rsia.hook_event.v1` `event: "session_end"` to `rsia capture --tool pi`, finalizing `ingest_trace`, `promote_scope`, checkpoint cleanup, and trusted trace submission.
5. **Trusted Trace Chain (`plan2:D-97`, `plan2:UV-32`)**: Eligible by design via `session_shutdown` (`session_end`) or legacy-session sweep (`parent_family = "rsia-capture-sessions"`); pending live verification (`plan2:A2-29`).

## Files

- `mcp.json`: standard `mcpServers.rsiagent` fragment matching `conformance-vectors/mcp-config/pi.mcp.json`.
- `tool-class-map.json`: normative `1.11.0` pi tool-name to `tool_class` mapping table.
- `extension.mjs`: zero-dependency `@earendil-works/pi-coding-agent` `1.11.0` extension module.
- `extension.test.mjs`: `node:test` verification suite.
- `samples/*.json`: synthetic payloads (synthetic, not captured from a real host) covering `before_agent_start`, `tool_result` (bash error/ok and edit), `session_compact`, and `session_shutdown`.
