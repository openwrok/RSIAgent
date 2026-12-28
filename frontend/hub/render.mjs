// Terminal command rendering for POST /api/commands/render (plan2:RV-121).
// Not implemented yet. bff.mjs calls this one function and nothing else here:
//
//   renderCommand(rawBody, config) -> { status, body }
//
// rawBody  Buffer, the request body as received, at most 72 KiB
// config   { rsiaUrl, namespace, formal: null | { socket, authorityUid } }
// body     sent to the browser as JSON; errors are { error: { code } }
//
// It must stay a pure function: no I/O, no network, no command execution.
export function renderCommand(_rawBody, _config) {
  return { status: 501, body: null };
}
