# OpenCode Host Adapter (V1 Plugin) (`plan2:P2-8`, `plan2:D-96`, `plan2:D-115`, `plan2:UV-22`)

- **Tier**: Required host tool for OpenCode V1 (`@opencode-ai/plugin`); OpenCode V2 (`@opencode/plugin`) is optional and incompatible (`plan2:D-115`).
- **Official Documentation & Source Provenance**:
  - OpenCode MCP Servers: `https://opencode.ai/docs/mcp-servers/` and `https://opencode.ai/config.json` (`McpLocalConfig` under `mcp` for V1; `mcp.servers` for V2; spec baseline `1.19.6`, checked `2027-01-01`).
  - OpenCode V1 Plugin SDK: `https://opencode.ai/docs/plugins/` and `github.com/anomalyco/opencode` (`packages/plugin/src/index.ts`, `@opencode-ai/plugin` `1.19.6`).
- **Live Verification Status**: MCP connection verified on `1.19.6`; V1 plugin runtime and write capture remain pending live-host testing (`plan2:UV-22`, `plan2:A2-27`). Current unverified capability boundary: read-only recall until live write verification is recorded (if plugin injection fails on live host, fall back to model-initiated `evo_prepare` via bridge default completion per `plan2:D-96`).

## V1 Plugin Behavior (`plugin.mjs`)

OpenCode does not use a static shell-hook JSON file; `rsia mcp-config --tool opencode --part hooks` therefore refuses closed with `hooks_format_not_available` (exit code 1). Instead, install `plugin.mjs` (zero external dependencies, Node `26.10.0` ESM, uses `child_process.execFile` without shell interpolation):

1. **`chat.message`**: Records latest `{ sessionID, prompt, model }` per session. If `hostTokenFile` is configured and this is the session's first recall, invokes `rsia capture --tool opencode --phase start` once first (`plan2:D-115`), then invokes `rsia recall --tool opencode --part all` and caches the recalled text per session for the entire turn.
2. **`experimental.chat.system.transform`**: Appends the session's cached recalled context into `output.system` **in-place** (`output.system.push(text)`, never reassigning `output.system`) and reuses that same cached context across all follow-up model calls within the turn without re-running `rsia recall`. When `input.sessionID` is missing or empty, does not inject and never falls back to another session. If `chat.message` did not run for the turn, runs session-level `rsia recall` once and caches the result for the rest of the turn; `session.idle` clears the turn cache. Failures fail open without throwing.
3. **`tool.execute.after`**: When `hostTokenFile` is configured, forwards `{ tool, sessionID, callID, args, title, output, metadata }` to `rsia capture --tool opencode --phase event`. When multiple `--scope` values are configured (`RSIA_SCOPES` / `options.scopes`), recall passes all scopes while capture omits `--scope` (falling back to project-derived scope) and emits a one-time notice on `stderr` upon the first capture call.
   - Tool class mapping: `bash` -> `exec`; `edit`, `write`, `patch`, `multiedit` -> `edit`; `read` -> `read`; `grep`, `glob`, `list` -> `search`; all others -> `other`.
   - `bash` requires explicit integer `metadata.exit` / `metadata.exitCode` or explicit `error` / `isError`; ambiguous payloads fail closed with `payload_schema_changed`.
4. **`event` (`session.idle` / `session.compacted`) & `session.idle`**: On `session.idle`, invokes `rsia capture --tool opencode --phase flush` when `hostTokenFile` is configured. On `session.compacted`, invokes offline `rsia recall --tool opencode --part all` with `event: "post_compact"`.
5. **Session Finalization & Trusted Trace Chain (`plan2:D-97`, `plan2:UV-32`)**: OpenCode has no session-end hook; sessions finalize via 30-minute legacy-session sweep during the next `--phase start`, submitting `StoredTraceAuthority` (`parent_family = "rsia-capture-sessions"`) when final `exec` `tool_result` is `ok` (pending live verification).

## Configuration Environment Variables (for `plugin.mjs`)

- `RSIA_ENDPOINT`: loopback `http://127.0.0.1:<port>` or `http://[::1]:<port>`
- `RSIA_AGENT_TOKEN_FILE`: path to `0600` Agent token file
- `RSIA_HOST_TOKEN_FILE`: optional path to `0600` Host token file (omit for read-only recall)
- `RSIA_STATE_DIR`: state root directory
- `RSIA_BIN`: optional path to `rsia` executable (default `"rsia"`)
- `RSIA_BANK_ID`, `RSIA_SCOPES`: optional bank identifier and comma-separated scope IDs

## Files

- `mcp.v1.json`, `mcp.v2.json`: OpenCode V1 (`mcp.rsiagent`) and V2 (`mcp.servers.rsiagent`) MCP fragments matching `conformance-vectors/mcp-config/opencode*.mcp.json`.
- `plugin.mjs`: zero-dependency `@opencode-ai/plugin` V1 adapter implementation.
- `plugin.test.mjs`: `node:test` verification suite.
- `samples/*.json`: synthetic payloads (synthetic, not captured from a real host) covering `chat.message`, `tool.execute.after` (bash error/ok, edit, and ambiguous fail-closed rejection sample), and `session.idle`.
