// Hub backend-for-frontend (plan2:H1-08, plan2:H3-05). Read-only: it serves
// static pages, forwards health and view reads with the observer token, and
// renders commands for the operator to run. Node built-in modules only.
//
//   node frontend/hub/bff.mjs --observer-token-file <path>
//     [--listen 127.0.0.1:7789] [--rsia-url http://127.0.0.1:7788]
//     [--namespace default]
//     [--formal-socket <path> --formal-authority-uid <uid>]
import { closeSync, constants, fstatSync, lstatSync, openSync, readFileSync, realpathSync } from 'node:fs';
import { Agent, createServer, request as httpRequest, STATUS_CODES } from 'node:http';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { renderCommand } from './render.mjs';

export const H1_VIEWS = Object.freeze([
  'view.candidates.list',
  'view.candidates.pending',
  'view.candidate.diff',
  'view.releases.chain',
  'view.reports.list',
  'view.skills.list',
  'view.skills.search',
  'view.jobs.list',
  'view.budget.summary',
  'view.memory.banks',
  'view.memory.records',
  'view.memory.recall',
]);

export const VIEWS = Object.freeze([
  ...H1_VIEWS,
  'view.findings.list',
]);

const ALLOWED_VIEWS = new Set(VIEWS);

export const CREDENTIAL_VARIABLES = Object.freeze([
  'RSIA_ADMIN_TOKEN',
  'RSIA_MANAGEMENT_TOKEN',
  'RSIA_HOST_TOKEN',
  'RSIA_EVALUATOR_TOKEN',
  'RSIA_HTTP_TOKEN',
]);

export const FLAGS = Object.freeze([
  '--listen',
  '--rsia-url',
  '--observer-token-file',
  '--namespace',
  '--formal-socket',
  '--formal-authority-uid',
]);

export const LIMITS = Object.freeze({
  requestBytes: 16 * 1024,
  renderBytes: 72 * 1024,
  upstreamBytes: 512 * 1024,
  upstreamMs: 4000,
});

const SECURITY_HEADERS = Object.freeze({
  'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Cache-Control': 'no-store',
});

const STATIC_TYPES = Object.freeze({
  '.html': 'text/html; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
});

// Carries a fixed code only: startup messages never quote an argument or file.
export class StartupError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

const badArguments = () => new StartupError('bff_invalid_arguments');

// The two loopback literals and an explicit port; names are not accepted.
function loopback(text, allowZero = false) {
  const match = /^(127\.0\.0\.1|\[::1\]):(0|[1-9][0-9]{0,4})$/.exec(text);
  const port = match ? Number(match[2]) : NaN;
  if (!match || port > 65535 || (port === 0 && !allowZero)) throw badArguments();
  return { host: match[1] === '[::1]' ? '::1' : '127.0.0.1', port };
}

export function parseArgs(argv, { allowPortZero = false } = {}) {
  const given = new Map();
  for (let i = 0; i < argv.length; i += 2) {
    if (!FLAGS.includes(argv[i]) || given.has(argv[i]) || argv[i + 1] === undefined) throw badArguments();
    given.set(argv[i], argv[i + 1]);
  }
  const listen = loopback(given.get('--listen') ?? '127.0.0.1:7789', allowPortZero);
  const rsiaUrl = given.get('--rsia-url') ?? 'http://127.0.0.1:7788';
  if (!rsiaUrl.startsWith('http://')) throw badArguments();
  const upstream = loopback(rsiaUrl.slice('http://'.length));
  const namespace = given.get('--namespace') ?? 'default';
  if (!/^[A-Za-z0-9._:-]{1,128}$/.test(namespace)) throw badArguments();
  const socket = given.get('--formal-socket');
  const uid = given.get('--formal-authority-uid');
  if ((socket === undefined) !== (uid === undefined)) throw badArguments();
  let formal = null;
  if (socket !== undefined) {
    if (socket === '' || !/^(0|[1-9][0-9]{0,9})$/.test(uid) || Number(uid) > 0xffffffff) throw badArguments();
    formal = Object.freeze({ socket, authorityUid: Number(uid) });
  }
  const tokenPath = given.get('--observer-token-file');
  if (!tokenPath) throw badArguments();
  return { listen, upstream, tokenPath, config: Object.freeze({ rsiaUrl, namespace, formal }) };
}

// A regular file, mode 0600, owned by this user, not a link; 16 to 4096
// printable ASCII bytes after at most one trailing newline is removed.
export function readObserverToken(path) {
  const refuse = () => new StartupError('bff_observer_token_file_invalid');
  let fd;
  try {
    if (!lstatSync(path).isFile()) throw refuse();
    fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = fstatSync(fd);
    if (!info.isFile() || (info.mode & 0o7777) !== 0o600 || info.uid !== process.geteuid() || info.size > 4097) throw refuse();
    const token = readFileSync(fd).toString('latin1').replace(/\n$/, '');
    if (!/^[\x20-\x7e]{16,4096}$/.test(token)) throw refuse();
    return token;
  } catch {
    throw refuse();
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

// An empty body and no code: the specification names no code for these.
function reply(response, status, body = '', type = 'application/json') {
  const headers = { ...SECURITY_HEADERS, 'Content-Length': Buffer.byteLength(body) };
  if (body.length > 0) headers['Content-Type'] = type;
  if (status >= 400) headers.Connection = 'close';
  response.writeHead(status, headers);
  response.end(body);
}

const replyError = (response, status, code) => reply(response, status, JSON.stringify({ error: { code } }));

// Resolves null as soon as the body is known to exceed the limit.
function readBody(request, limit) {
  return new Promise((resolve, reject) => {
    const tooLarge = () => {
      request.removeAllListeners('data');
      request.resume();
      resolve(null);
    };
    if (Number(request.headers['content-length']) > limit) return tooLarge();
    const chunks = [];
    let size = 0;
    request.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) return tooLarge();
      chunks.push(chunk);
    });
    request.on('end', () => resolve(Buffer.concat(chunks)));
    request.on('error', reject);
  });
}

// The only code that talks to serve. `path` is always one of the fixed reads.
function forward({ upstream, token, agent, upstreamMs }, method, path, body, signal) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (result) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      outgoing.destroy();
      resolve(result);
    };
    const headers = { Authorization: `Bearer ${token}` };
    if (body !== null) Object.assign(headers, { 'Content-Type': 'application/json', 'Content-Length': body.length });
    const outgoing = httpRequest({ host: upstream.host, port: upstream.port, method, path, headers, agent, signal });
    const timer = setTimeout(() => done({ failure: 'upstream_timeout' }), upstreamMs);
    outgoing.on('error', () => done({ failure: 'unavailable' }));
    outgoing.on('response', (incoming) => {
      const status = incoming.statusCode;
      if (status < 200 || (status >= 300 && status < 400)) return done({ failure: 'unavailable' });
      if (Number(incoming.headers['content-length']) > LIMITS.upstreamBytes) return done({ failure: 'upstream_too_large' });
      const chunks = [];
      let size = 0;
      incoming.on('data', (chunk) => {
        size += chunk.length;
        if (size > LIMITS.upstreamBytes) return done({ failure: 'upstream_too_large' });
        chunks.push(chunk);
      });
      incoming.on('error', () => done({ failure: 'unavailable' }));
      incoming.on('close', () => {
        done(incoming.complete ? { status, body: Buffer.concat(chunks) } : { failure: 'unavailable' });
      });
    });
    outgoing.end(body ?? undefined);
  });
}

// Step 4: the four route groups. A known path with another method is 405.
function route(url, views = VIEWS) {
  if (url === '/') return { method: 'GET', kind: 'static', file: 'index.html' };
  const file = /^\/static\/([A-Za-z0-9_-][A-Za-z0-9._-]*)$/.exec(url)?.[1];
  if (file) return { method: 'GET', kind: 'static', file };
  if (url === '/api/health') return { method: 'GET', kind: 'health' };
  if (url === '/api/commands/render') return { method: 'POST', kind: 'render' };
  const view = url.startsWith('/api/view/') ? url.slice('/api/view/'.length) : '';
  if (views.includes(view)) return { method: 'POST', kind: 'view', view };
  return null;
}

function serveStatic(response, staticDir, file) {
  const dot = file.lastIndexOf('.');
  const type = Object.hasOwn(STATIC_TYPES, file.slice(dot)) ? STATIC_TYPES[file.slice(dot)] : null;
  let content = null;
  if (type) {
    try {
      const path = join(staticDir, file);
      if (lstatSync(path).isFile()) content = readFileSync(path);
    } catch {
      // Absent or unreadable: not found.
    }
  }
  if (content === null) return reply(response, 404);
  return reply(response, 200, content, type);
}

async function handle(state, request, response) {
  const { authority, token } = state;
  // 1. Host: exactly the address listened on, sent once (DNS rebinding).
  const hosts = request.rawHeaders.filter((value, i) => i % 2 === 0 && value.toLowerCase() === 'host').length;
  if (hosts !== 1 || request.headers.host !== authority()) return replyError(response, 403, 'host_mismatch');
  // 2. Fetch metadata.
  const site = request.headers['sec-fetch-site'] ?? '';
  if (site.split(',').some((value) => ['cross-site', 'same-site'].includes(value.trim()))) {
    return replyError(response, 403, 'cross_site_forbidden');
  }
  // 3. Origin: required on POST, checked whenever present.
  const origin = request.headers.origin;
  if ((request.method === 'POST' || origin !== undefined) && origin !== `http://${authority()}`) {
    return replyError(response, 403, 'origin_mismatch');
  }
  // 4. Path and method.
  const target = route(request.url, state.views);
  if (!target) return reply(response, 404);
  if (request.method !== target.method) return reply(response, 405);
  // 5. Size.
  const body = await readBody(request, target.kind === 'render' ? LIMITS.renderBytes : LIMITS.requestBytes);
  if (body === null) return reply(response, 413);

  if (target.kind === 'static') return serveStatic(response, state.staticDir, target.file);
  if (target.kind === 'render') {
    const rendered = state.render(body, state.config);
    return reply(response, rendered.status, rendered.body === null ? '' : JSON.stringify(rendered.body));
  }

  const gone = new AbortController();
  response.on('close', () => gone.abort());
  const result = target.kind === 'health'
    ? await forward(state, 'GET', '/v2/health', null, gone.signal)
    : await forward(state, 'POST', `/v1/manage/${target.view}`, body, gone.signal);
  if (result.failure === 'upstream_timeout') return replyError(response, 504, result.failure);
  if (result.failure === 'upstream_too_large') return replyError(response, 502, result.failure);
  // Never hand the browser an answer that carries the token.
  if (result.failure || result.body.includes(token)) return reply(response, 502);
  return reply(response, result.status, result.body);
}

// Requests Node rejects before any handler still get the security headers.
function refuseRaw(socket, status) {
  if (!socket.writable || socket._httpMessage?.headersSent) return socket.destroy();
  const headers = Object.entries(SECURITY_HEADERS).map(([name, value]) => `${name}: ${value}\r\n`).join('');
  socket.end(`HTTP/1.1 ${status} ${STATUS_CODES[status]}\r\n${headers}Content-Length: 0\r\nConnection: close\r\n\r\n`);
}

export function createBff({ listen, upstream, config, token, staticDir, render = renderCommand, upstreamMs = LIMITS.upstreamMs, views = VIEWS }) {
  if (!Array.isArray(views) || views.some((name) => typeof name !== 'string' || !ALLOWED_VIEWS.has(name))) {
    throw badArguments();
  }
  const allowedViews = Object.freeze([...new Set(views)]);
  const host = listen.host === '::1' ? '[::1]' : listen.host;
  const server = createServer({ requireHostHeader: false, requestTimeout: 30_000 });
  const authority = () => `${host}:${server.address().port}`;
  // A private agent: the global one can be pointed at a proxy by the
  // environment, which would hand the token to that proxy.
  const agent = new Agent({ keepAlive: false });
  const state = { authority, upstream, config, token, staticDir, render, upstreamMs, agent, views: allowedViews };
  server.on('request', (request, response) => {
    handle(state, request, response).catch(() => {
      // No details: they could quote the request or the token.
      if (response.headersSent) response.destroy();
      else reply(response, 500);
    });
  });
  server.on('checkExpectation', (_request, response) => reply(response, 417));
  server.on('clientError', (error, socket) => {
    const status = { HPE_HEADER_OVERFLOW: 431, ERR_HTTP_REQUEST_TIMEOUT: 408 }[error.code] ?? 400;
    refuseRaw(socket, status);
  });
  return { server, authority };
}

export async function startBff(argv, env, { allowPortZero = false, staticDir, render, upstreamMs, views } = {}) {
  if (CREDENTIAL_VARIABLES.some((name) => Object.hasOwn(env, name))) {
    throw new StartupError('bff_forbidden_credential_env');
  }
  const { listen, upstream, tokenPath, config } = parseArgs(argv, { allowPortZero });
  const token = readObserverToken(tokenPath);
  const { server, authority } = createBff({
    listen, upstream, config, token, render, upstreamMs, views,
    staticDir: staticDir ?? fileURLToPath(new URL('./static', import.meta.url)),
  });
  await new Promise((resolve, reject) => {
    server.once('error', () => reject(new StartupError('bff_listen_failed')));
    server.listen({ host: listen.host, port: listen.port, ipv6Only: true }, resolve);
  });
  return {
    host: listen.host,
    port: server.address().port,
    authority: authority(),
    origin: `http://${authority()}`,
    close: () => new Promise((resolve) => {
      server.closeAllConnections();
      server.close(resolve);
    }),
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  try {
    const bff = await startBff(process.argv.slice(2), process.env);
    console.error(`rsia hub listening on ${bff.origin}`);
  } catch (error) {
    const code = error instanceof StartupError ? error.code : 'bff_startup_failed';
    console.error(code);
    process.exitCode = code === 'bff_listen_failed' || code === 'bff_startup_failed' ? 1 : 2;
  }
}
