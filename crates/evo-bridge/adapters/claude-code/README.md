# Claude Code Host Adapter Contract (`plan2:P2-8`, `plan2:AM-24`, `plan2:D-115`)

- **Tier**: Required host tool (`plan2:D-96`, `plan2:D-109`).
- **Official Documentation Provenance**: Anthropic Claude Code Hooks reference (`https://docs.anthropic.com/en/docs/claude-code/hooks`), spec baseline version `2.1.358`, checked `2027-01-01`.
- **Live Verification Status**: Pending live-host runs (`plan2:UV-07`, `plan2:A2-12`, `plan2:A2-22`, `plan2:A2-23`). Current unverified capability boundary: read-only recall until live write verification is recorded.

## Host Adapter Contract (`plan2:AM-24`, `plan2:AM-32`, `plan2:AM-42`, `plan2:D-85`, `plan2:D-97`, `plan2:RV-73`, `plan2:RV-77`, `plan2:RV-80`, `plan2:RV-86`)

1. **Process & Route Isolation**: Runs as an independent subprocess spawned by host lifecycle hooks, reads only its `0600` Host token file, and calls only `/v1/host/*` and `GET /v2/health` (re-reading `memory_banks` once on `409 epoch_mismatch`).
2. **Session `run_id` Resolution**: Reads `run_id` from the same session's recall state files in strict order `recall` -> `memory` -> `skills` (selecting highest `n` and `attempts`; `notices` is never consulted). When unavailable, emits `run_id_unavailable` on stderr, performs zero network requests, and retains the local buffer.
3. **Zero Host State Coupling**: Never reads host credentials, never writes host configuration files, and never parses host transcript files; all events come exclusively from hook stdin payloads.
4. **Worktree Path Normalization & Echo Protection**: Rewrites worktree root prefixes to relative paths in `path`, `command`, and `content` before sending, while preserving exact byte spans from `<rsia_memory_context`, `<rsia_skill_context`, or `<rsia_notice` through the first matching closing tag (or field end if unclosed).
5. **Fail-Closed Schema Drift Detection**: Any missing required field (`session_id`, `hook_event_name`, `tool_name`, or `error` on `PostToolUseFailure`) or unexpected event name stops capture with `payload_schema_changed` on stderr and exit code `0`, without guessing fields.
6. **Trusted Trace Evolution Chain (`plan2:D-97`, `plan2:UV-32`)**: Eligible by design. After `ingest_trace` returns `committed` or `no_candidates` during `SessionEnd` (`timeout: 10`) or legacy-session sweep, sessions whose final `exec` `tool_result` has `outcome == "ok"` submit one `StoredTraceAuthority` (`parent_family = "rsia-capture-sessions"`, `id = "strace-..."`) to `POST /v1/host/trace`, subject to the 2-per-UTC-day host quota and `--no-trace` override. Live-host confirmation of the hook model field (`plan2:UV-07`) and live write session (`plan2:A2-12`) remain pending live-machine execution.

## Hook Mapping & Settings Placement

- Configuration snippets belong in the host user or project settings JSON (not a plugin), because `SessionEnd` requires an explicit `"timeout": 10` seconds to raise the host default 1.5 s shutdown budget (`plan2:RV-73`, `plan2:D-115`).
- `UserPromptSubmit` -> `rsia recall --tool claude-code --part all ...` (`timeout: 5`), stdout `{"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"..."}}`.
- `SessionStart` (`matcher: "compact"`) -> same `rsia recall` command (`timeout: 5`), increments offline compaction counter without network I/O.
- `SessionStart` (`matcher: "startup|clear|fork"`, excluding `"resume"`) -> `rsia capture --tool claude-code --phase start ...` (`timeout: 10`).
- `PostToolUse` & `PostToolUseFailure` (`matcher: "*"`) -> `rsia capture --tool claude-code --phase event ...` (`timeout: 5`).
- `Stop` -> `rsia capture --tool claude-code --phase flush ...` (`timeout: 10`).
- `SessionEnd` -> `rsia capture --tool claude-code --phase end ...` (`timeout: 10`).
- Tool class mapping (`plan2:UV-07`): `Bash` -> `exec`; `Edit`, `Write`, `NotebookEdit` -> `edit`; `Read` -> `read`; `Grep`, `Glob` -> `search`; all others -> `other`. `PostToolUseFailure` extracts `Exit code <n>` strictly from line 1 of `error`.

## Files

- `mcp.json`, `hooks.json`, `hooks.read-only.json`: byte-identical to `conformance-vectors/mcp-config/claude-code.*`.
- `samples/*.json`: sanitized synthetic payloads conforming to the documented Claude Code hook schemas (live host captures pending `plan2:A2-12`).
