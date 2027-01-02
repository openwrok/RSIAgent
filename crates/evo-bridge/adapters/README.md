# Host Tool Adapters (`plan2:P2-8`)

This directory contains the deterministic host configuration snippets, Host Adapter Contract documentation, sanitized hook payload samples, OpenCode V1 plugin, pi extension, and planned acceptance test manifest for RSIAgent (`plan2:P2-8`, `plan2:AM-24`, `plan2:AM-55`, `plan2:D-85`, `plan2:D-96`, `plan2:D-97`, `plan2:D-109`, `plan2:D-115`, `plan2:RV-72`, `plan2:RV-73`, `plan2:RV-77`, `plan2:RV-80`).

## Adapter Inventory & Live-Verification Status

No live host-tool verification records (`reports/host-support/<tool>.json`) exist yet in this stage. Until live host runs are recorded (`plan2:A2-12`, `plan2:A2-22`, `plan2:A2-23`, `plan2:A2-27`, `plan2:A2-29`), no tool claims live write verification; optional tools without write capture hooks are read-only recall only, and required tools remain pending live-host verification for write capture and trusted-trace submission.

| Tool | Tier | MCP Config Snippet | Hook / Extension Entry | Capture Conversion | Live Verification | Capability Claim Boundary | Trusted Trace Chain (`plan2:D-97`, `plan2:UV-32`) |
|---|---|---|---|---|---|---|---|
| `claude-code` | Required | `claude-code/mcp.json` | `claude-code/hooks.json`, `claude-code/hooks.read-only.json` | `convert_claude_code_hook` | Pending live host (`plan2:UV-07`, `plan2:A2-12`, `plan2:A2-22`, `plan2:A2-23`) | Read-only recall until live write verification | Eligible by design via `SessionEnd` (`timeout: 10`) or legacy sweep when final `exec` `tool_result` is `ok`; pending live run |
| `codex` | Required | `codex/mcp.toml` | `codex/hooks.json`, `codex/hooks.read-only.json` (`additionalContextLimit: 7500`) | `convert_codex_hook` (fail-closed on unstructured `tool_response`) | Pending live interactive host (`plan2:D-106`, `plan2:A2-27`) | Read-only recall until live write verification | Eligible by design via 30-min legacy sweep on next `--phase start` (`SessionEnd` omitted); pending live run |
| `antigravity` | Required | `antigravity/mcp.json` | `antigravity/hooks.json`, `antigravity/hooks.read-only.json` (`injectSteps`, `Stop` `decision`) | `convert_antigravity_hook` | Pending live interactive host (`plan2:D-106`, `plan2:UV-26`, `plan2:A2-27`) | Read-only recall until live write verification | Eligible by design via 30-min legacy sweep on next `--phase start`; pending live run |
| `opencode` | Required (V1) | `opencode/mcp.v1.json`, `opencode/mcp.v2.json` | `opencode/plugin.mjs` (`@opencode-ai/plugin` `1.19.6`) | `convert_opencode_hook` + neutral `rsia.hook_event.v1` | Pending live host (`plan2:UV-22`, `plan2:A2-27`) | Read-only recall until live write verification | Eligible by design via 30-min legacy sweep on next `--phase start`; pending live run |
| `pi` | Required | `pi/mcp.json` | `pi/extension.mjs` (`@earendil-works/pi-coding-agent` `1.11.0`) | `convert_pi_hook_event` + neutral `rsia.hook_event.v1` | Pending live host (`plan2:UV-25`, `plan2:A2-29`) | Read-only recall until live write verification | Eligible by design via `session_shutdown` (`session_end`) or legacy sweep; pending live run |
| `gemini-cli` | Optional | `gemini-cli/mcp.json` | `gemini-cli/hooks.read-only.json` (`BeforeAgent`, `timeout: 5000` ms) | Refused closed (`PayloadSchemaChanged`) | Pending live host (`plan2:A2-27`) | Read-only recall only | Not eligible (optional recall-only tool) |
| `cursor` | Optional | `cursor/mcp.json` | `cursor/hooks.read-only.json` (`sessionStart`, `mode: "recent"`) | Refused closed (`PayloadSchemaChanged`) | Pending live host (`plan2:UV-21`, `plan2:A2-27`) | Read-only recall only | Not eligible (optional recall-only tool) |
| `generic` | Community | `generic/mcp.json` | `generic/hooks.json`, `generic/hooks.read-only.json` | `convert_generic_hook_event` (`rsia.hook_event.v1`) | Conformance suite (`plan2:A2-28`, stand-in mock until live serve) | Community adapter (uncertified); read-only recall if `capture_command` is `null` | Eligible only when `capture_command` is non-null and session ends with `exec` `ok` |

## Non-Negotiable Boundaries

- All configuration snippets are rendered purely in memory and printed to stdout; RSIAgent never writes host configuration files (`plan2:MT-18`, `plan2:CP-6`).
- Public `rsia mcp-config --part hooks` remains gated behind `HOOKS_AVAILABLE = false` (`hooks_not_available_before_v2`, exit code 1) until v2 hook activation (`plan2:D-106`, `plan2:MT-18`).
- Any live-host payload shape that cannot be confirmed from the specification or official vendor documentation fails closed with `payload_schema_changed` and zero guessing (`plan2:AM-24`).
- `planned-tests.p2-8.json` records the `rsia.planned_tests.v1` acceptance test entries for `plan2:A2-12` and `plan2:A2-27` through `plan2:A2-29` for inclusion in `governance/planned-tests.json`.
