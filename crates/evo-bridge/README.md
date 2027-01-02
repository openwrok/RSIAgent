# `evo-bridge` (`plan2:AM-11`, `plan2:D-64`, `plan2:D-96`, `plan2:D-97`, `plan2:D-120`)

`evo-bridge` is the client-side host integration crate for RSIAgent: MCP stdio
bridge forwarding (`bridge`), deterministic host snippet rendering
(`mcp_config`), recall hook execution (`recall`), session capture buffering and
trusted-trace assembly (`capture`), session/project scope derivation (`scope`),
and findings client polling (`findings`). It holds no direct database or engine
dependencies (`evo-storage`, `evo-engine`, `sqlx`).

## Capture Redaction Boundary

Client-side capture redaction (`rsia capture` local buffer normalization in
`capture/normalize.rs` and trusted-trace assembly in `capture/trusted_trace.rs`)
uses the compiled-in `evo_core::tripwire` ruleset (shared with engine
preparation) under the following explicit scope and boundary:

- **Per-field redaction scope**: echo stripping and tripwire redaction run
  **per event field** (`call_id`, `command`, `content`, `path`, `role`), and the
  post-JSON-escaping safety pass in `capture/trusted_trace.rs` likewise runs
  strictly inside each serialized JSON string field value so punctuation in one
  field cannot swallow adjacent JSON fields or drop benign tool output (for
  example, `rg "key='" src` or `grep -n "token='" .env`).
- **Nested containers and escaped keys within a field**: within each field,
  redaction descends through multi-layer nested JSON/container structures
  (objects, arrays, and stringified inner JSON payloads) under secret-named keys
  (for example `{"a":{"password":["<value>"]}}`) and decodes `\uXXXX` / `\xXX`
  escaped key names and values (for example `\u0022token\u0022` or
  `\u0074oken`) before applying the compiled `evo_core::tripwire` value gates.
- **Cross-field PEM private-key blocks**: before per-field scrubbing runs,
  `capture` pre-detects PEM private-key blocks (`-----BEGIN ... PRIVATE KEY-----`)
  across the event's string fields so a private key split across fields (for
  example `BEGIN` in `command` and the base64 body + `END` in `content`) is
  scrubbed in every participating field rather than erasing only the `BEGIN`
  header.
- **Explicit field-boundary limitation**: outside cross-field PEM private-key
  blocks and standalone self-identifying token prefixes (such as `ghp_...`,
  `sk_live_...`, `AKIA...`, or JWTs), key-contextual redaction is **bounded per
  field**. A bare high-entropy value appearing alone in another field without a
  secret key name or self-identifying prefix will not be recognized by
  key-contextual rules across the field boundary.
- **Fail-closed line framing**: if post-JSON-escaping redaction corrupts
  single-line JSONL framing on a trace event, that line is dropped fail-closed
  and `rsia capture` emits only the count (`dropped_event_lines=<N>`) on
  `stderr` without printing any event content.
