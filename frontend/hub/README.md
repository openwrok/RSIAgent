# Hub

A read-only web view of one `rsia serve` instance. `bff.mjs` is the only
entry point. It uses Node built-in modules only and has no package
dependencies.

```
node frontend/hub/bff.mjs --observer-token-file <path>
```

| Option | Default | Rule |
|---|---|---|
| `--observer-token-file <path>` | required | regular file, mode 0600, owned by this user, not a link |
| `--listen <addr>` | `127.0.0.1:7789` | `127.0.0.1:<port>` or `[::1]:<port>` |
| `--rsia-url <url>` | `http://127.0.0.1:7788` | `http://127.0.0.1:<port>` or `http://[::1]:<port>` |
| `--namespace <ns>` | `default` | used only in rendered commands |
| `--formal-socket <path>` and `--formal-authority-uid <uid>` | absent | both or neither; never connected to |

It refuses to start when `RSIA_ADMIN_TOKEN`, `RSIA_MANAGEMENT_TOKEN`,
`RSIA_HOST_TOKEN`, `RSIA_EVALUATOR_TOKEN` or `RSIA_HTTP_TOKEN` is set.

Test: `node --test frontend/hub/tests/bff.test.mjs`.
`node frontend/hub/tests/mock-serve.mjs <port> <token>` stands in for serve
during page work.

## Routes

| Path | Method | Answer |
|---|---|---|
| `/`, `/static/<name>` | GET | a file from `static/` |
| `/api/health` | GET | serve's `GET /v2/health` |
| `/api/view/<name>` | POST | serve's `POST /v1/manage/<name>`, for the views in `VIEWS` |
| `/api/commands/render` | POST | the result of `renderCommand` |

## For pages (`static/`)

- `/` is `static/index.html`. Other files are `/static/<name>`: one level,
  no leading dot, ending in `.html`, `.mjs`, `.js`, `.css` or `.svg`.
- The content security policy allows same-origin files only: no inline script
  or style, no external reference, no form submission.
- Call the API with `fetch` in its default mode. With `mode: 'same-origin'` or
  `no-cors` the browser sends `Origin: null` under this referrer policy, and
  the POST is refused.
- Request bodies are at most 16 KiB (72 KiB for render).
- A view answer, success or error, is serve's status and body unchanged.
- Errors have the shape `{"error":{"code":"..."}}`: 403 `host_mismatch`,
  `cross_site_forbidden`, `origin_mismatch`; 504 `upstream_timeout` (4 s);
  502 `upstream_too_large` (over 512 KiB).
- 404, 405, 413, 500 and any other 502 have an empty body.

## For command rendering (`render.mjs`)

Replace the body of `renderCommand`; `bff.mjs` needs no change.

```
renderCommand(rawBody, config) -> { status, body }
```

- `rawBody`: `Buffer`, as received, at most 72 KiB. Parsing it, including
  duplicate keys and integer range, belongs to the renderer.
- `config`: `{ rsiaUrl, namespace, formal }`, where `formal` is `null` or
  `{ socket, authorityUid }`. The observer token is not passed.
- `body`: an object sent as JSON (`null` for an empty body). Success is
  `{ command, request_sha256 }`; errors are `{ error: { code } }`.
- The function is synchronous and pure: no I/O and no command execution. A
  thrown error becomes an empty 500.

Until it is implemented the route answers 501 with an empty body.
