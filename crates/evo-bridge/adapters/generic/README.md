# Generic Host Adapter Contract (`plan2:P2-8`, `plan2:AM-55`, `plan2:D-96`, `plan2:D-115`, `plan2:RV-72`, `plan2:A2-28`)

- **Tier**: Community adapter contract (uncertified). Adapters passing all 6 vectors (or `not_applicable` where declared) against a real `rsia serve` instance register as "Community Adapter (Uncertified)"; adapters with `capture_command: null` additionally state "read-only recall only" (`plan2:AM-55`, `plan2:A2-28`).
- **Schemas**: `conformance-vectors/host-adapter/schemas/rsia.hook_input.v1.schema.json`, `rsia.hook_event.v1.schema.json`, and `rsia.host_adapter_manifest.v1.schema.json`.
- **Conformance Suite**: `conformance-vectors/host-adapter/` (6 vectors) and `scripts/run_host_adapter_conformance.py` (currently stand-in mock mode `eligible_for_adapter_registration: false` until live `rsia serve` + `rsia init` wiring in `plan2:A2-28`).

## Output & Exit-Code Invariants

- `--part mcp`: single-line JSON string array (direct argv, no shell interpolation).
- `--part hooks`: single-line JSON object `{"recall_command":[...],"capture_command":[...]|null,"input_schemas":{"rsia.hook_input.v1":...,"rsia.hook_event.v1":...}}`.
- `rsia recall --tool generic` and `rsia capture --tool generic` emit plain text (or empty) on stdout, exactly one JSON status line `{"status":...,"error_class":...|null}` on stderr, and exit strictly `0` or `1` (never `2`).

## Files

- `mcp.json`: single-line JSON argv array rendered from `conformance-vectors/mcp-config/args.json`.
- `hooks.json`, `hooks.read-only.json`: single-line JSON objects rendered by `mcp_config::render_hooks` from `conformance-vectors/mcp-config/args.json`.
