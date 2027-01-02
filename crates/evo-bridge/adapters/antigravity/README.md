# Antigravity Host Adapter (`plan2:P2-8`, `plan2:D-96`, `plan2:D-106`, `plan2:D-109`, `plan2:D-115`, `plan2:UV-26`)

- **Tier**: Required host tool (`plan2:D-96`, `plan2:D-109`).
- **Official Documentation Provenance**:
  - Antigravity MCP documentation: `https://antigravity.google/docs/mcp` (checked `2027-01-01`).
  - Antigravity Lifecycle Hooks documentation: `https://antigravity.google/docs/hooks` (`https://antigravity.google/docs/hooks.md`, protojson camelCase input/output contracts for `SessionStart`, `PreInvocation` `injectSteps`, `PostToolUse` `result`/`error`, and `Stop` `decision`; checked `2027-01-02`).
- **Live Verification Status**: **Unverified on a real host** (`plan2:D-106` limits interactive tool-only usage and forbids headless automation; `plan2:UV-26` and `plan2:A2-27` live runs pending). The injection wrapper (`injectSteps`), `Stop` `decision` handling, `PostToolUse` `result` format, and `invocationNum` reset scope are grounded in the official hooks page above and remain unverified on a real host. Current unverified capability boundary: read-only recall until live write verification is recorded.

## Documented Event Set (`plan2:UV-26`) & Output Contracts

Per `https://antigravity.google/docs/hooks` (checked `2027-01-02`), the host hooks JSON maps top-level hook names (here `"rsiagent"`) to event handler arrays, with a 30 s default timeout:

- `PreInvocation` (flat handler array, no matcher): invokes `rsia recall --tool antigravity --part all ...` (`timeout: 30`).
  - Stdin uses camelCase protojson fields (`conversationId`, `cwd`, `workspacePaths`, `modelName`, `lastUserInput`, `hookEventName: "PreInvocation"`, `invocationNum`, `initialNumSteps`).
  - `rsia recall --tool antigravity` currently assumes `invocationNum` is per-turn (`invocationNum == 0` recalls; `invocationNum > 0` debounces with exit 0, empty stdout, and 0 network requests). **Awaiting real-host verification (`plan2:UV-26`) -- known limitation:** the official hooks page does not explicitly specify whether `invocationNum` resets on each user turn or increments across the entire conversation session; if real-host testing proves `invocationNum` is per-session, only the first turn of a session will recall via `PreInvocation` (subsequent turns fall back to model-initiated `evo_prepare` over MCP).
  - Stdout when context is non-empty uses the `PreInvocation` `injectSteps` wrapper from `https://antigravity.google/docs/hooks` (checked `2027-01-02`, unverified on a real host):
    `{"injectSteps":[{"systemMessage":{"systemMessage":"<context>"}}],"terminationBehavior":""}`.
  - When injection cannot be verified on a live host version, fallback is explicit model-initiated `evo_prepare` over MCP (`plan2:D-96`).
- `SessionStart` (flat handler array): invokes `rsia capture --tool antigravity --phase start ...` (`timeout: 30`), outputting `{}`.
- `PostToolUse` (grouped `{matcher, hooks}` array with `matcher: "*"`): invokes `rsia capture --tool antigravity --phase event ...` (`timeout: 30`), outputting `{}`.
  - Per `https://antigravity.google/docs/hooks` (checked `2027-01-02`), stdin provides `conversationId`, `cwd`, `hookEventName: "PostToolUse"`, `toolCall: {id, name, args}`, `result` (string tool output), and optional `error` (string runtime error). Whether `error` remains empty `""` when `run_command` exits non-zero and reports `"Command exited with code <n>."` on line 1 of `result` is not stated in the official hooks documentation and is **unverified on a real host** (`plan2:UV-26`).
  - `convert_antigravity_hook` reads `result` and `error` strictly (never guessing on missing `result`, non-string `error`/`result`, or undeterminable outcomes): undocumented shell/command tool names (`command_status`, `send_command_input`, `bash`, `Bash`) are not in the official Antigravity tool list and are rejected closed with `payload_schema_changed`; non-empty `error` records `outcome: "error"`; when `error` is empty/absent, only `run_command` (`exec`) parses line 1 of `result` for `"Command exited with code <n>."` (`0` -> `ok`, non-zero -> `error`, unverified on a real host) and fails closed with `payload_schema_changed` if line 1 does not match, matching the Codex and OpenCode fail-closed policy.
  - Tool class mapping: `run_command` -> `exec` (`command_status`, `send_command_input`, `bash`, `Bash` refused closed); `edit_file`, `write_file`, `replace_file_content`, `multi_replace_file_content`, `write_to_file` -> `edit`; `read_file`, `view_file`, `view_file_outline`, `view_code_item` -> `read`; `grep_search`, `find_by_name`, `list_dir`, `search_files` -> `search`; all others -> `other`.
- `Stop` (flat handler array): invokes `rsia capture --tool antigravity --phase flush ...` (`timeout: 30`), outputting `{"decision":"allow"}` per `https://antigravity.google/docs/hooks` (checked `2027-01-02`, where any `decision` other than `"continue"` permits stopping; unverified on a real host) so the turn stops normally while flushing and updating the turn-end checkpoint (`plan2:D-96`, `plan2:D-115`).
- No `SessionEnd` event exists in Antigravity; sessions finalize via the 30-minute legacy-session sweep during the next `--phase start`.
- **Trusted Trace Chain (`plan2:D-97`, `plan2:UV-32`)**: Eligible by design via legacy-session sweep (`parent_family = "rsia-capture-sessions"`); pending live interactive verification (`plan2:A2-27`, `plan2:UV-26`).

## Files

- `mcp.json`: standard `mcpServers.rsiagent` fragment matching `conformance-vectors/mcp-config/antigravity.mcp.json`.
- `hooks.json`, `hooks.read-only.json`: Antigravity named-hook JSON fragments rendered by `mcp_config::render_hooks`.
- `samples/*.json`: synthetic payloads (synthetic, not captured from a real host) covering `PreInvocation` (`invocationNum: 0` and follow-up `invocationNum: 2`), `SessionStart`, `PostToolUse` (`run_command` ok/error via `result`, `edit_file`, and ambiguous fail-closed rejection sample `post-tool-use-ambiguous.reject.json`), and `Stop`.
