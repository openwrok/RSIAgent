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

Test: `node --test frontend/hub/tests/*.test.mjs`.
`node frontend/hub/tests/mock-serve.mjs <port> <token>` stands in for serve
during page work.

## Shells the rendered commands were tested with

The round trip test runs on Linux for every pull request, under `/bin/sh`
(dash), bash 5.2 and zsh 5.9. The shells that come with macOS (`/bin/zsh`,
`/bin/bash` 3.2.57 and `/bin/sh`, which is bash 3.2 in POSIX mode) are **not
tested**. Before running a rendered command on a Mac for the first time, run
`RSIA_REQUIRE_ZSH=1 node --test frontend/hub/tests/render.test.mjs` on that
machine. It must report 0 failures and 0 skips.

In the same workflow, the `frontend` job has no zsh and marks the zsh case as
skipped; the `zsh-round-trip` job installs zsh and fails without it. The
`macos-system-shells-manual` job runs only when started by hand, so a skipped
entry for it on a pull request is not a test result.

## Routes

| Path | Method | Answer |
|---|---|---|
| `/`, `/static/<name>` | GET | a file from `static/` |
| `/api/health` | GET | serve's `GET /v2/health` |
| `/api/view/<name>` | POST | serve's `POST /v1/manage/<name>`, for the views in `VIEWS` |
| `/api/commands/render` | POST | the result of `renderCommand` |

## Pages (`static/`)

`app.mjs` shows the nine views of the first phase plus the Findings view
(`view.findings.list`), pages through them with the returned cursor, and offers
approval, canary, activation, rollback and `findings.ack` commands.
A rollback takes the target row's `environment_digest`; without it no command is
offered. Rules for changes:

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

## Command rendering (`render.mjs`)

`POST /api/commands/render` takes `{"operation", "payload"}` and answers
`{"command", "request_sha256"}`, or `{"error":{"code":"..."}}` with status 400:
`invalid_input`, `operation_not_renderable`, `formal_channel_unconfigured` or
`approval_material_incomplete`, checked in that order. A `release.*` payload
has exactly the fields of its command and no `operation`.

The function behind it, `renderCommand(rawBody, config)`, is pure: it takes the
body bytes and the startup values, never the observer token, and runs nothing.
Every value in a command line is quoted; the request is one line of canonical
JSON in a quoted here-document.

## For the page that shows a command

- Send the request in the POST body only, never in the address.
- Show `command` with `textContent`. The operator copies and runs it; it has no
  trailing newline, so pasting does not run it.
- Say beside it that a here-document body is kept in shell history. For
  `findings.ack` the `note` is stored as a digest but appears there in clear.
- A value may hold U+007F or bidirectional control characters, which a page or
  terminal does not show plainly; mark them.
