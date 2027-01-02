# Codex Host Adapter (`plan2:P2-8`, `plan2:D-106`, `plan2:D-109`, `plan2:D-115`)

- **Tier**: Required host tool (`plan2:D-96`, `plan2:D-109`).
- **Official Documentation & Source Provenance**:
  - OpenAI Codex MCP documentation: `https://developers.openai.com/codex/mcp`
  - OpenAI Codex repository (`github.com/openai/codex`), spec baseline `v0.179.0`, checked `2027-01-01`:
    - `codex-rs/core/config.schema.json` (`RawMcpServerConfig`, `[mcp_servers.rsiagent]`)
    - `codex-rs/protocol/src/hooks.rs` (`HookEventsToml`, `HookHandlerConfig`, `additionalContextLimit`)
    - `codex-rs/hooks/src/engine/discovery.rs` (standalone hooks JSON and per-handler trust fingerprint)
    - `codex-rs/hooks/src/events/session_start.rs` (`SessionStartSource`: `startup`, `resume`, `clear`, `compact`, `fork`)
    - `codex-rs/hooks/src/events/user_prompt_submit.rs`, `post_tool_use.rs`, `stop.rs`
    - `codex-rs/hooks/src/events/session_end.rs` (1 s default / 3 s ceiling -> `SessionEnd` deliberately omitted)
- **Live Verification Status**: Pending live interactive host testing (`plan2:D-106` limits interactive tool-only usage and forbids headless automation; `plan2:A2-27` live verification pending). Current unverified capability boundary: read-only recall until live write verification is recorded.

## Hook Configuration & Client Trust Notice (`plan2:D-115`)

- `UserPromptSubmit`: invokes `rsia recall --tool codex --part all ...` with `"timeout": 5` and `"additionalContextLimit": 7500` (raises Codex's default 2,500-token spill threshold so up to 10,000 UTF-16 code units pass directly into the model request).
- `SessionStart` (`matcher: "compact"`): invokes the same `rsia recall` command (`timeout: 5`) for offline compaction counting.
- `SessionStart` (`matcher: "startup|clear|fork"`, excluding `"resume"`): invokes `rsia capture --tool codex --phase start ...` (`timeout: 10`).
- `PostToolUse` (`matcher: "*"`): invokes `rsia capture --tool codex --phase event ...` (`timeout: 5`).
- `Stop`: invokes `rsia capture --tool codex --phase flush ...` (`timeout: 10`).
- `SessionEnd`: **omitted** because Codex enforces a 1 s default / 3 s ceiling on `SessionEnd`; sessions are finalized by the 30-minute legacy-session sweep during the next `--phase start`.
- **Client Trust Requirement**: Hooks in Codex must be explicitly reviewed and trusted by the user inside the Codex client before they run (`rsia mcp-config --tool codex --part hooks` emits this notice on stderr while keeping stdout valid JSON).

## Fail-Closed Conversion & Pending Live-Host Items

- Tool class mapping: `Bash`, `shell`, `exec_command`, `local_shell` -> `exec`; `apply_patch`, `Edit`, `Write` -> `edit`; `Read` -> `read`; `Grep`, `Glob` -> `search`; all others -> `other`.
- **Fail-closed boundary (pending live host capture)**: `convert_codex_hook` requires an explicit machine-verifiable outcome indicator in `tool_response` (integer `exit_code`, boolean `is_error`, or boolean `success`). Any unstructured string or unverified `tool_response` layout fails closed with `payload_schema_changed` rather than guessing success vs failure. Exact live `v0.179.0` `SessionStart` source strings and `PostToolUse` `tool_response` fields remain pending interactive live-host capture (`plan2:D-106`, `plan2:A2-27`).
- **Trusted Trace Chain (`plan2:D-97`, `plan2:UV-32`)**: Eligible by design via legacy-session sweep during the next session's `--phase start` (`parent_family = "rsia-capture-sessions"`); pending live interactive verification.

## Files

- `mcp.toml`: Codex TOML `[mcp_servers.rsiagent]` fragment matching `conformance-vectors/mcp-config/codex.mcp.toml`.
- `hooks.json`, `hooks.read-only.json`: Codex standalone hooks JSON fragments rendered by `mcp_config::render_hooks`.
- `samples/*.json`: synthetic payloads (synthetic, not captured from a real host) covering recall, compaction, structured `PostToolUse` success/failure/edit, `Stop`, and fail-closed rejection samples (`post-tool-use-unverified-response.reject.json`, `post-tool-use-object-no-outcome.reject.json`).
