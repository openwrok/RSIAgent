# Antigravity Host Adapter (`plan2:P2-8`, `plan2:D-96`, `plan2:D-106`, `plan2:D-109`, `plan2:D-115`, `plan2:UV-26`)

- **Tier**: Required host tool (`plan2:D-96`, `plan2:D-109`).
- **Official Documentation Provenance**:
  - Antigravity MCP documentation: `https://antigravity.google/docs/mcp`
  - Antigravity 2.0 Customization System Lifecycle Hooks Guide (`docs/hooks.md`, protojson camelCase input/output contracts, checked `2027-01-01`).
- **Live Verification Status**: Pending live interactive host testing (`plan2:D-106` limits interactive tool-only usage and forbids headless automation; `plan2:UV-26` and `plan2:A2-27` live runs pending). Current unverified capability boundary: read-only recall until live write verification is recorded.

## Documented Event Set (`plan2:UV-26`) & Output Contracts

Per the Antigravity 2.0 Lifecycle Hooks specification, the host hooks JSON maps top-level hook names (here `"rsiagent"`) to event handler arrays, with a 30 s default timeout:

- `PreInvocation` (flat handler array, no matcher): invokes `rsia recall --tool antigravity --part all ...` (`timeout: 30`).
  - Stdin uses camelCase protojson fields (`conversationId`, `cwd`, `workspacePaths`, `modelName`, `lastUserInput`, `hookEventName: "PreInvocation"`, `invocationNum`, `initialNumSteps`).
  - Because `PreInvocation` fires before every model call in a turn, `rsia recall --tool antigravity` debounces follow-up calls where `invocationNum > 0` (exit 0, empty stdout, 0 network requests) so memory/skills/notices inject only at turn start (`invocationNum == 0`).
  - Stdout when context is non-empty uses the strict `PreInvocationHookResult` protojson shape:
    `{"injectSteps":[{"systemMessage":{"systemMessage":"<context>"}}],"terminationBehavior":""}`.
  - When injection cannot be verified on a live host version, fallback is explicit model-initiated `evo_prepare` over MCP (`plan2:D-96`).
- `SessionStart` (flat handler array): invokes `rsia capture --tool antigravity --phase start ...` (`timeout: 30`), outputting `{}`.
- `PostToolUse` (grouped `{matcher, hooks}` array with `matcher: "*"`): invokes `rsia capture --tool antigravity --phase event ...` (`timeout: 30`), outputting `{}`.
  - Stdin provides `conversationId`, `cwd`, `hookEventName: "PostToolUse"`, `toolCall: {id, name, args}`, and optional `error` (present when failed; Antigravity does not pass raw successful stdout to `PostToolUse`).
  - Tool class mapping: `run_command` -> `exec`; `edit_file`, `write_file`, `replace_file_content`, `multi_replace_file_content`, `write_to_file` -> `edit`; `read_file`, `view_file`, `view_file_outline`, `view_code_item` -> `read`; `grep_search`, `find_by_name`, `list_dir` -> `search`; all others -> `other`.
- `Stop` (flat handler array): invokes `rsia capture --tool antigravity --phase flush ...` (`timeout: 30`), outputting `{"decision":"allow"}` so the turn stops normally while flushing and updating the turn-end checkpoint (`plan2:D-96`, `plan2:D-115`).
- No `SessionEnd` event exists in Antigravity; sessions finalize via the 30-minute legacy-session sweep during the next `--phase start`.
- **Trusted Trace Chain (`plan2:D-97`, `plan2:UV-32`)**: Eligible by design via legacy-session sweep (`parent_family = "rsia-capture-sessions"`); pending live interactive verification (`plan2:A2-27`, `plan2:UV-26`).

## Files

- `mcp.json`: standard `mcpServers.rsiagent` fragment matching `conformance-vectors/mcp-config/antigravity.mcp.json`.
- `hooks.json`, `hooks.read-only.json`: Antigravity named-hook JSON fragments rendered by `mcp_config::render_hooks`.
- `samples/*.json`: sanitized payloads covering `PreInvocation` (`invocationNum: 0` and follow-up `invocationNum: 2`), `SessionStart`, `PostToolUse` (`run_command` ok/error and `edit_file`), and `Stop`.
