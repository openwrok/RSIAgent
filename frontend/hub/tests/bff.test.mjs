import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { chmodSync, chownSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer as createHttpServer, request as httpRequest } from 'node:http';
import { connect, createServer as createNetServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { CREDENTIAL_VARIABLES, FLAGS, H1_VIEWS, LIMITS, StartupError, VIEWS, createBff, parseArgs, readObserverToken, startBff } from '../bff.mjs';
import { RESPONSES, startMockServe } from './mock-serve.mjs';
import { check, responseSchema } from './schema-check.mjs';

const TOKEN = 'observer-token-9f3c1a7e55b04d2e';
const BFF = fileURLToPath(new URL('../bff.mjs', import.meta.url));
const SECURITY = {
  'content-security-policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  'x-content-type-options': 'nosniff',
  'referrer-policy': 'no-referrer',
  'cache-control': 'no-store',
};

function scratch(t) {
  const dir = mkdtempSync(join(tmpdir(), 'rsia-hub-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function tokenFile(dir, content = `${TOKEN}\n`, mode = 0o600, name = 'observer.token') {
  const path = join(dir, name);
  writeFileSync(path, content);
  chmodSync(path, mode);
  return path;
}

async function setup(t, { listen = '127.0.0.1', upstream = '127.0.0.1', extra = [], options = {} } = {}) {
  const dir = scratch(t);
  const mock = await startMockServe({ token: TOKEN, host: upstream });
  t.after(() => mock.close());
  const bff = await startBff(
    ['--listen', `${listen}:0`, '--rsia-url', mock.url, '--observer-token-file', tokenFile(dir), ...extra],
    {},
    { allowPortZero: true, ...options },
  );
  t.after(() => bff.close());
  return { mock, bff, dir };
}

const responses = [];

// Sends one request with exactly the given headers and records the raw answer.
function send(bff, { method = 'GET', path = '/', headers = {}, body, origin = method === 'POST' } = {}) {
  const all = { host: bff.authority, ...(origin ? { origin: `http://${bff.authority}` } : {}), ...headers };
  for (const key of Object.keys(all)) if (all[key] === undefined) delete all[key];
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: bff.host, port: bff.port, method, path, headers: all, agent: false, setHost: false }, (res) => {
      const chunks = [];
      res.on('data', (chunk) => chunks.push(chunk));
      res.on('end', () => {
        const answer = { status: res.statusCode, headers: res.headers, raw: res.rawHeaders.join('\n'), body: Buffer.concat(chunks) };
        answer.text = answer.body.toString('utf8');
        responses.push(answer);
        resolve(answer);
      });
    });
    req.on('error', reject);
    req.end(body);
  });
}

function rawExchange(bff, text) {
  return new Promise((resolve, reject) => {
    const socket = connect({ host: bff.host, port: bff.port }, () => socket.write(text));
    const chunks = [];
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('end', () => resolve(Buffer.concat(chunks).toString('latin1')));
    socket.on('error', reject);
    socket.setTimeout(5000, () => socket.destroy(new Error('no answer')));
  });
}

const code = (answer) => JSON.parse(answer.text).error.code;
const assertSecurity = (answer) => {
  for (const [name, value] of Object.entries(SECURITY)) assert.equal(answer.headers[name], value, name);
  assert.equal(answer.headers['access-control-allow-origin'], undefined);
};

test('the view list is the twelve H-1 names plus view.findings.list for H-3', () => {
  const frozen = JSON.parse(readFileSync(new URL('../../../docs/phase2/norms/n7-views-findings/views.json', import.meta.url)));
  assert.equal(H1_VIEWS.length, 12);
  assert.ok(H1_VIEWS.includes('view.candidates.pending'));
  assert.ok(!H1_VIEWS.includes('view.findings.list'));
  assert.deepEqual([...H1_VIEWS].sort(), frozen.views.filter((v) => v.wired_stage !== 'H-3').map((v) => v.name).sort());

  assert.equal(VIEWS.length, 13);
  assert.deepEqual([...VIEWS].sort(), Object.keys(RESPONSES).sort());
  assert.ok(VIEWS.includes('view.findings.list'));
  assert.deepEqual([...VIEWS].sort(), frozen.views.map((v) => v.name).sort());
});

test('mock responses match the frozen response schemas', () => {
  let checked = 0;
  for (const view of VIEWS) {
    assert.deepEqual(check(responseSchema(view), RESPONSES[view]), [], view);
    checked += 1;
  }
  assert.equal(checked, 13);
  assert.notDeepEqual(check(responseSchema('view.skills.list'), { items: [{ id: 'x' }], next_cursor: null, as_of_ms: 0 }), []);
  // Conditional rules in view.findings.list.response (allOf + if/then/else).
  const badAck = {
    items: [{
      finding_key: 'a'.repeat(32), kind: 'budget_low', severity: 'warn', subject_id: 's',
      occurrence: 'o', summary: 'x', since_ms: null, acked: true, ack: null,
    }],
    next_cursor: null,
    as_of_ms: 1,
    truncated_kinds: [],
  };
  assert.notDeepEqual(check(responseSchema('view.findings.list'), badAck), []);
  const badSkillsLevel = {
    items: [{
      finding_key: 'a'.repeat(32), kind: 'capacity_near_limit', severity: 'warn', subject_id: 'skills:instance',
      occurrence: 'skills:instance:2026-12#critical', summary: 'x', since_ms: null, acked: false, ack: null,
    }],
    next_cursor: null,
    as_of_ms: 1,
    truncated_kinds: [],
  };
  assert.notDeepEqual(check(responseSchema('view.findings.list'), badSkillsLevel), []);
});

test('candidate diff, skill search and job list schemas accept and refuse', () => {
  const refusals = (view, body) => check(responseSchema(view), body);
  const accepted = (view, body) => assert.deepEqual(refusals(view, body), [], JSON.stringify(body).slice(0, 200));
  const refused = (view, body) => assert.notDeepEqual(refusals(view, body), [], JSON.stringify(body).slice(0, 200));
  const without = (object, key) => Object.fromEntries(Object.entries(object).filter(([name]) => name !== key));
  const stub = { id: 'x', state: 'revoked' };
  // Every key of the body and of its item is required, and neither takes another one.
  const closed = (view, body, optional = []) => {
    accepted(view, body);
    for (const key of Object.keys(body)) refused(view, without(body, key));
    refused(view, { ...body, extra: 1 });
    const [item] = body.items;
    for (const key of Object.keys(item)) if (!optional.includes(key)) refused(view, { ...body, items: [without(item, key)] });
    refused(view, { ...body, items: [{ ...item, extra: 1 }] });
  };
  const withItem = (body, change) => ({ ...body, items: [{ ...body.items[0], ...change }] });

  const diff = RESPONSES['view.candidate.diff'];
  closed('view.candidate.diff', diff);
  for (const change of ['added', 'modified', 'removed']) accepted('view.candidate.diff', withItem(diff, { change }));
  accepted('view.candidate.diff', { ...withItem(diff, { unified_diff: '', truncated: true }), truncated: true });
  accepted('view.candidate.diff', { ...diff, items: [] });
  accepted('view.candidate.diff', withItem(diff, { unified_diff: 'a'.repeat(262144) }));
  for (const change of [{ change: 'renamed' }, { unified_diff: null }, { added_bytes: -1 }, { removed_bytes: 1.5 }, { unified_diff: 'a'.repeat(262145) }]) {
    refused('view.candidate.diff', withItem(diff, change));
  }
  refused('view.candidate.diff', { ...diff, next_cursor: 'c' });
  refused('view.candidate.diff', withItem(diff, { truncated: true }));
  refused('view.candidate.diff', withItem(diff, { removed_bytes: -1 }));
  const digests = ['parent_digest', 'bundle_digest', 'edit_manifest_digest'];
  const gone = { ...diff, items: [stub], parent_digest: null, bundle_digest: null, edit_manifest_digest: null };
  accepted('view.candidate.diff', gone);
  for (const key of digests) {
    refused('view.candidate.diff', { ...diff, [key]: null });
    refused('view.candidate.diff', { ...diff, [key]: 'A'.repeat(64) });
    refused('view.candidate.diff', { ...diff, [key]: `${'a'.repeat(64)}\n` });
    refused('view.candidate.diff', { ...gone, [key]: 'a'.repeat(64) });
  }
  refused('view.candidate.diff', { ...gone, truncated: true });
  refused('view.candidate.diff', { ...gone, items: [] });
  refused('view.candidate.diff', { ...gone, items: [{ ...stub, extra: 1 }] });
  refused('view.candidate.diff', { ...gone, items: [stub, stub] });
  refused('view.candidate.diff', { ...gone, items: diff.items });
  refused('view.candidate.diff', { ...diff, items: [stub] });

  const search = RESPONSES['view.skills.search'];
  closed('view.skills.search', search);
  accepted('view.skills.search', { ...search, items: [], next_cursor: 'c' });
  for (const change of [{ score: 0 }, { score: null }, { content_bytes: -1 }, { content_prefix: 'a'.repeat(257) }, { applicability_prefix: 'a'.repeat(257) }, { item_truncated: false }]) {
    refused('view.skills.search', withItem(search, change));
  }
  refused('view.skills.search', { ...search, items: [stub] });
  refused('view.skills.search', { ...search, next_cursor: 'c'.repeat(513) });
  refused('view.skills.search', { ...search, items: Array(51).fill(search.items[0]) });

  const jobs = RESPONSES['view.jobs.list'];
  closed('view.jobs.list', jobs);
  for (const state of ['queued', 'running', 'draining', 'succeeded', 'failed', 'cancelled', 'blocked']) {
    accepted('view.jobs.list', withItem(jobs, { state }));
  }
  accepted('view.jobs.list', withItem(jobs, { error_code: 'conflict', finished_at: 2, item_truncated: true }));
  accepted('view.jobs.list', { ...jobs, items: [stub] });
  for (const change of [{ state: 'revoked' }, { state: 'done' }, { operation: null }, { actor: null }, { finished_at: '2' }, { created_at: '1' }, { owner_actor: 'a' }]) {
    refused('view.jobs.list', withItem(jobs, change));
  }
});

// Some hosts have IPv6 switched off. CI never skips the [::1] run.
const ipv6 = await new Promise((resolve) => {
  const probe = createNetServer();
  probe.on('error', () => resolve(false));
  probe.listen(0, '::1', () => probe.close(() => resolve(true)));
});

for (const [listen, upstream] of [['127.0.0.1', '127.0.0.1'], ['[::1]', '::1']]) {
  const skip = upstream === '::1' && !ipv6 && !process.env.CI && 'this host has no ::1';
  test(`health and every listed view are forwarded over ${listen}`, { skip }, async (t) => {
    const { mock, bff } = await setup(t, { listen, upstream });
    assert.equal(bff.origin, `http://${listen}:${bff.port}`);
    const health = await send(bff, { path: '/api/health' });
    assert.equal(health.status, 200);
    assertSecurity(health);
    for (const view of VIEWS) {
      const body = JSON.stringify({ page_size: 2 });
      const answer = await send(bff, { method: 'POST', path: `/api/view/${view}`, body, headers: { cookie: 'a=b', authorization: 'Bearer from-browser', 'x-role': 'admin' } });
      assert.equal(answer.status, 200, view);
      assert.deepEqual(JSON.parse(answer.text), RESPONSES[view]);
      assertSecurity(answer);
    }
    assert.deepEqual(
      mock.requests.map((r) => `${r.method} ${r.url}`),
      ['GET /v2/health', ...VIEWS.map((view) => `POST /v1/manage/${view}`)],
    );
    for (const request of mock.requests) {
      assert.equal(request.headers.authorization, `Bearer ${TOKEN}`);
      assert.equal(request.headers.cookie, undefined);
      assert.equal(request.headers['x-role'], undefined);
      assert.equal(request.headers.origin, undefined);
    }
  });
}

test('step 1: a Host other than the listen address is refused', async (t) => {
  const { mock, bff } = await setup(t);
  for (const host of ['localhost:' + bff.port, `[::1]:${bff.port}`, `127.0.0.1:${bff.port + 1}`, '127.0.0.1', 'rebind.invalid', `127.0.0.1:${bff.port}.`]) {
    const answer = await send(bff, { path: '/api/health', headers: { host } });
    assert.equal(answer.status, 403, host);
    assert.equal(code(answer), 'host_mismatch');
    assertSecurity(answer);
  }
  const twice = await rawExchange(bff, `GET /api/health HTTP/1.1\r\nHost: ${bff.authority}\r\nHost: rebind.invalid\r\nConnection: close\r\n\r\n`);
  assert.match(twice, /^HTTP\/1\.1 403 /);
  const none = await rawExchange(bff, 'GET /api/health HTTP/1.1\r\nConnection: close\r\n\r\n');
  assert.match(none, /^HTTP\/1\.1 403 [\s\S]*host_mismatch/);
  assert.equal(mock.requests.length, 0);
});

test('a [::1] listener accepts only the [::1] form of Host and Origin', async (t) => {
  // Carried over IPv4 so that it runs on hosts without ::1.
  const mock = await startMockServe({ token: TOKEN });
  t.after(() => mock.close());
  const { config, upstream } = parseArgs(['--observer-token-file', 't', '--rsia-url', mock.url]);
  const { server, authority } = createBff({ listen: { host: '::1' }, upstream, config, token: TOKEN, staticDir: '/nonexistent' });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); }));
  const { port } = server.address();
  assert.equal(authority(), `[::1]:${port}`);
  const bff = { host: '127.0.0.1', port, authority: `[::1]:${port}` };
  const path = '/api/view/view.jobs.list';
  assert.equal((await send(bff, { method: 'POST', path, body: '{}' })).status, 200);
  assert.equal(code(await send(bff, { path, headers: { host: `127.0.0.1:${port}` } })), 'host_mismatch');
  assert.equal(code(await send(bff, { method: 'POST', path, body: '{}', headers: { origin: `http://127.0.0.1:${port}` } })), 'origin_mismatch');
  assert.equal(mock.requests.length, 1);
});

test('step 2: cross-site and same-site fetches are refused', async (t) => {
  const { mock, bff } = await setup(t);
  for (const value of ['cross-site', 'same-site', 'same-origin, cross-site']) {
    const answer = await send(bff, { path: '/api/health', headers: { 'sec-fetch-site': value } });
    assert.equal(answer.status, 403, value);
    assert.equal(code(answer), 'cross_site_forbidden');
    assertSecurity(answer);
  }
  assert.equal(mock.requests.length, 0);
  for (const value of ['same-origin', 'none']) {
    assert.equal((await send(bff, { path: '/api/health', headers: { 'sec-fetch-site': value } })).status, 200, value);
  }
});

test('step 3: POST needs the exact Origin; a GET that carries one is checked', async (t) => {
  const { mock, bff } = await setup(t);
  const path = '/api/view/view.jobs.list';
  for (const origin of [undefined, 'null', `http://localhost:${bff.port}`, `https://${bff.authority}`, `http://${bff.authority}/`, 'http://foreign.invalid']) {
    const answer = await send(bff, { method: 'POST', path, body: '{}', origin: false, headers: { origin } });
    assert.equal(answer.status, 403, String(origin));
    assert.equal(code(answer), 'origin_mismatch');
    assertSecurity(answer);
  }
  const get = await send(bff, { path: '/api/health', headers: { origin: 'http://foreign.invalid' } });
  assert.equal(code(get), 'origin_mismatch');
  assert.equal(mock.requests.length, 0);
  assert.equal((await send(bff, { path: '/api/health', headers: { origin: `http://${bff.authority}` } })).status, 200);
});

test('the checks run in order: host, fetch site, origin, route, size', async (t) => {
  const { bff } = await setup(t);
  const big = 'x'.repeat(LIMITS.requestBytes + 1);
  const base = { method: 'POST', path: '/nowhere', body: big, origin: false };
  const headers = { host: 'rebind.invalid', 'sec-fetch-site': 'cross-site' };
  assert.equal(code(await send(bff, { ...base, headers })), 'host_mismatch');
  assert.equal(code(await send(bff, { ...base, headers: { 'sec-fetch-site': 'cross-site' } })), 'cross_site_forbidden');
  assert.equal(code(await send(bff, base)), 'origin_mismatch');
  assert.equal((await send(bff, { ...base, origin: true })).status, 404);
});

test('step 4: only the four route groups exist', async (t) => {
  const { mock, bff } = await setup(t);
  const missing = [
    '/api', '/api/health/', '/api/health?x=1', '/api/view/', '/api/view/view.unknown', '/api/view/findings.ack',
    '/api/view/source.revoke',
    '/api/view/view.jobs.list/..', '/api/view/view%2ejobs.list', '/api/commands', '/api/commands/render/', '/v1/health',
    '/v2/health', '/v1/manage/view.jobs.list', '/v1/manage/findings.ack', '/healthz', '/static', '/static/', '/favicon.ico',
    `http://${bff.authority}/api/health`,
  ];
  for (const path of missing) {
    const answer = await send(bff, { method: 'POST', path, body: '{}' });
    assert.equal(answer.status, 404, path);
    assert.equal(answer.body.length, 0);
    assertSecurity(answer);
    assert.equal((await send(bff, { path })).status, 404, path);
  }
  for (const [method, path] of [['POST', '/'], ['POST', '/static/app.mjs'], ['POST', '/api/health'], ['GET', '/api/view/view.jobs.list'], ['GET', '/api/view/view.findings.list'], ['GET', '/api/commands/render'], ['PUT', '/api/view/view.jobs.list'], ['DELETE', '/api/health'], ['OPTIONS', '/api/view/view.jobs.list'], ['HEAD', '/api/health']]) {
    const answer = await send(bff, { method, path });
    assert.equal(answer.status, 405, `${method} ${path}`);
    assertSecurity(answer);
  }
  assert.equal(mock.requests.length, 0);
});

test('H-1 view whitelist excludes view.findings.list while H-3 forwards it', async (t) => {
  const h1 = await setup(t, { options: { views: H1_VIEWS } });
  const refused = await send(h1.bff, { method: 'POST', path: '/api/view/view.findings.list', body: '{}' });
  assert.equal(refused.status, 404);
  assert.equal(refused.body.length, 0);
  assertSecurity(refused);
  assert.equal(h1.mock.requests.length, 0);

  const h3 = await setup(t);
  const allowed = await send(h3.bff, { method: 'POST', path: '/api/view/view.findings.list', body: JSON.stringify({ include_acked: false }) });
  assert.equal(allowed.status, 200);
  assert.deepEqual(JSON.parse(allowed.text), RESPONSES['view.findings.list']);
  assertSecurity(allowed);
  assert.deepEqual(h3.mock.requests.map((r) => `${r.method} ${r.url}`), ['POST /v1/manage/view.findings.list']);
  assert.equal(h3.mock.requests[0].headers.authorization, `Bearer ${TOKEN}`);
});

test('createBff/startBff refuse unknown or write view names and freeze the whitelist', async (t) => {
  const dir = scratch(t);
  writeFileSync(join(dir, 'token'), TOKEN, { mode: 0o600 });
  const mock = await startMockServe({ token: TOKEN });
  t.after(() => mock.close());
  const argv = ['--listen', '127.0.0.1:0', '--rsia-url', mock.url, '--observer-token-file', join(dir, 'token')];
  for (const badViews of [
    ['findings.ack'],
    ['view.jobs.list', 'release.approve'],
    ['view.nonexistent'],
    [''],
    [123],
    'view.jobs.list',
  ]) {
    assert.throws(
      () => createBff({
        listen: { host: '127.0.0.1', port: 0 },
        upstream: { host: '127.0.0.1', port: 7788 },
        config: { rsiaUrl: mock.url, namespace: 'default', formal: null },
        token: TOKEN,
        staticDir: dir,
        views: badViews,
      }),
      (err) => err instanceof StartupError && err.code === 'bff_invalid_arguments',
      String(badViews),
    );
    await assert.rejects(
      () => startBff(argv, {}, { allowPortZero: true, views: badViews }),
      (err) => err instanceof StartupError && err.code === 'bff_invalid_arguments',
      String(badViews),
    );
  }
  const mutable = ['view.jobs.list'];
  const bff = await startBff(argv, {}, { allowPortZero: true, views: mutable });
  t.after(() => bff.close());
  mutable.push('findings.ack', 'view.findings.list');
  assert.equal((await send(bff, { method: 'POST', path: '/api/view/findings.ack', body: '{}' })).status, 404);
  assert.equal((await send(bff, { method: 'POST', path: '/api/view/view.findings.list', body: '{}' })).status, 404);
  assert.equal((await send(bff, { method: 'POST', path: '/api/view/view.jobs.list', body: '{}' })).status, 200);
});

test('step 5: bodies over 16 KiB, and over 72 KiB for render, are refused', async (t) => {
  const seen = [];
  const render = (body, config) => { seen.push({ body, config }); return { status: 200, body: { length: body.length } }; };
  const { mock, bff } = await setup(t, { options: { render } });
  const view = '/api/view/view.jobs.list';
  const exact = await send(bff, { method: 'POST', path: view, body: 'x'.repeat(16 * 1024) });
  assert.equal(exact.status, 200);
  assert.equal(mock.requests[0].body.length, 16 * 1024);
  const over = await send(bff, { method: 'POST', path: view, body: 'x'.repeat(16 * 1024 + 1) });
  assert.equal(over.status, 413);
  assert.equal(over.body.length, 0);
  assertSecurity(over);
  const chunked = await send(bff, { method: 'POST', path: view, body: 'x'.repeat(16 * 1024 + 1), headers: { 'transfer-encoding': 'chunked' } });
  assert.equal(chunked.status, 413);
  assert.equal((await send(bff, { path: '/api/health', body: 'x'.repeat(16 * 1024 + 1), headers: { 'content-length': String(16 * 1024 + 1) } })).status, 413);
  assert.equal(mock.requests.length, 1);
  const render72 = await send(bff, { method: 'POST', path: '/api/commands/render', body: 'x'.repeat(72 * 1024) });
  assert.deepEqual(JSON.parse(render72.text), { length: 72 * 1024 });
  assert.equal((await send(bff, { method: 'POST', path: '/api/commands/render', body: 'x'.repeat(72 * 1024 + 1) })).status, 413);
  assert.equal(seen.length, 1);
});

test('render is handed the raw body and the startup values, and never goes upstream', async (t) => {
  const seen = [];
  const render = (body, config) => { seen.push({ body: body.toString(), config }); return { status: 400, body: { error: { code: 'invalid_input' } } }; };
  const { mock, bff, dir } = await setup(t, { options: { render } });
  const answer = await send(bff, { method: 'POST', path: '/api/commands/render', body: '{"a":1}' });
  assert.equal(answer.status, 400);
  assert.equal(code(answer), 'invalid_input');
  assertSecurity(answer);
  assert.deepEqual(seen, [{ body: '{"a":1}', config: { rsiaUrl: mock.url, namespace: 'default', formal: null } }]);
  assert.equal(mock.requests.length, 0);

  // With the formal pair the socket path is passed on and never connected to.
  let connections = 0;
  const socketPath = join(dir, 'formal.sock');
  const formal = createNetServer(() => { connections += 1; });
  await new Promise((resolve) => formal.listen(socketPath, resolve));
  t.after(() => new Promise((resolve) => formal.close(resolve)));
  const second = await setup(t, { options: { render }, extra: ['--formal-socket', socketPath, '--formal-authority-uid', '1001', '--namespace', 'ns_a'] });
  await send(second.bff, { method: 'POST', path: '/api/commands/render', body: '{}' });
  await send(second.bff, { path: '/api/health' });
  assert.deepEqual(seen.at(-1).config, { rsiaUrl: second.mock.url, namespace: 'ns_a', formal: { socket: socketPath, authorityUid: 1001 } });
  assert.equal(connections, 0);
});

test('a renderer that throws yields a bare 500', async (t) => {
  const { bff } = await setup(t, { options: { render: () => { throw new Error(TOKEN); } } });
  const answer = await send(bff, { method: 'POST', path: '/api/commands/render', body: '{}' });
  assert.equal(answer.status, 500);
  assert.equal(answer.body.length, 0);
  assertSecurity(answer);
});

test('static files: one level of regular files under static/, nothing else', async (t) => {
  const dir = scratch(t);
  const staticDir = join(dir, 'static');
  mkdirSync(join(staticDir, 'sub'), { recursive: true });
  writeFileSync(join(staticDir, 'index.html'), '<!doctype html>');
  writeFileSync(join(staticDir, 'app.mjs'), 'export {};');
  writeFileSync(join(staticDir, 'app.css'), 'body{}');
  writeFileSync(join(staticDir, 'notes.txt'), 'x');
  writeFileSync(join(staticDir, '.hidden.css'), 'x');
  writeFileSync(join(staticDir, 'sub', 'deep.css'), 'x');
  writeFileSync(join(dir, 'outside.css'), 'x');
  symlinkSync(join(dir, 'outside.css'), join(staticDir, 'link.css'));
  const { mock, bff } = await setup(t, { options: { staticDir } });
  for (const [path, type, text] of [
    ['/', 'text/html; charset=utf-8', '<!doctype html>'],
    ['/static/index.html', 'text/html; charset=utf-8', '<!doctype html>'],
    ['/static/app.mjs', 'text/javascript; charset=utf-8', 'export {};'],
    ['/static/app.css', 'text/css; charset=utf-8', 'body{}'],
  ]) {
    const answer = await send(bff, { path });
    assert.equal(answer.status, 200, path);
    assert.equal(answer.headers['content-type'], type);
    assert.equal(answer.text, text);
    assertSecurity(answer);
  }
  for (const path of ['/static/notes.txt', '/static/.hidden.css', '/static/sub/deep.css', '/static/link.css', '/static/../outside.css', '/static/%2e%2e%2foutside.css', '/static/..%2foutside.css', '/static/missing.css', '/static/sub', '/static/app.mjs?v=1']) {
    assert.equal((await send(bff, { path })).status, 404, path);
  }
  assert.equal(mock.requests.length, 0);
});

test('a missing static directory is a 404', async (t) => {
  const { bff } = await setup(t, { options: { staticDir: join(scratch(t), 'absent') } });
  assert.equal((await send(bff, { path: '/' })).status, 404);
});

test('serve errors pass through with their status', async (t) => {
  const { mock, bff } = await setup(t);
  mock.override = (_request, response) => {
    response.writeHead(400, { 'content-type': 'text/html', 'set-cookie': 'a=b', location: 'http://foreign.invalid' });
    response.end('{"error":{"code":"management_operation_not_wired"}}');
  };
  const answer = await send(bff, { method: 'POST', path: '/api/view/view.jobs.list', body: '{}' });
  assert.equal(answer.status, 400);
  assert.equal(code(answer), 'management_operation_not_wired');
  assert.equal(answer.headers['content-type'], 'application/json');
  assert.equal(answer.headers['set-cookie'], undefined);
  assert.equal(answer.headers.location, undefined);
  assertSecurity(answer);
});

test('a silent or slow serve yields 504 upstream_timeout', async (t) => {
  assert.equal(LIMITS.upstreamMs, 4000);
  const { mock, bff } = await setup(t, { options: { upstreamMs: 200 } });
  mock.override = () => {};
  const silent = await send(bff, { path: '/api/health' });
  assert.equal(silent.status, 504);
  assert.equal(code(silent), 'upstream_timeout');
  assertSecurity(silent);
  mock.override = (_request, response) => { response.writeHead(200); response.write('{"partial":'); };
  const stalled = await send(bff, { path: '/api/health' });
  assert.equal(stalled.status, 504);
  assert.ok(!stalled.text.includes('partial'));
});

test('a serve that does not answer is cut off after 4 s', async (t) => {
  const { mock, bff } = await setup(t);
  mock.override = () => {};
  const started = Date.now();
  const answer = await send(bff, { path: '/api/health' });
  const took = Date.now() - started;
  assert.equal(code(answer), 'upstream_timeout');
  assert.ok(took >= 3900 && took < 6000, String(took));
});

test('a response over 512 KiB yields 502 upstream_too_large with none of it', async (t) => {
  const { mock, bff } = await setup(t);
  const reply = (size, chunked) => (_request, response) => {
    response.writeHead(200, chunked ? {} : { 'content-length': size });
    response.end(Buffer.alloc(size, 'z'));
  };
  mock.override = reply(512 * 1024, false);
  assert.equal((await send(bff, { path: '/api/health' })).body.length, 512 * 1024);
  for (const chunked of [false, true]) {
    mock.override = reply(512 * 1024 + 1, chunked);
    const answer = await send(bff, { path: '/api/health' });
    assert.equal(answer.status, 502);
    assert.equal(code(answer), 'upstream_too_large');
    assert.ok(!answer.text.includes('zzz'));
    assertSecurity(answer);
  }
});

test('an unreachable, redirecting or broken-off serve yields a bare 502', async (t) => {
  const { mock, bff } = await setup(t);
  mock.override = (_request, response) => { response.writeHead(307, { location: 'http://foreign.invalid/' }); response.end(); };
  const redirect = await send(bff, { path: '/api/health' });
  assert.equal(redirect.status, 502);
  assert.equal(redirect.body.length, 0);
  assert.equal(redirect.headers.location, undefined);
  assert.equal(mock.requests.length, 1);
  mock.override = (_request, response) => { response.writeHead(200, { 'content-length': 100 }); response.write('half'); response.socket.end(); };
  const broken = await send(bff, { path: '/api/health' });
  assert.equal(broken.status, 502);
  assert.equal(broken.body.length, 0);
  await mock.close();
  const gone = await send(bff, { path: '/api/health' });
  assert.equal(gone.status, 502);
  assert.equal(gone.body.length, 0);
  assertSecurity(gone);
});

test('a serve answer that repeats the token is not passed to the browser', async (t) => {
  const { mock, bff } = await setup(t);
  mock.override = (request, response) => { response.writeHead(200); response.end(JSON.stringify({ echo: request.headers.authorization })); };
  const answer = await send(bff, { path: '/api/health' });
  assert.equal(answer.status, 502);
  assert.equal(answer.body.length, 0);
});

test('malformed requests are answered with the security headers too', async (t) => {
  const { bff } = await setup(t);
  for (const [text, status] of [
    ['GET /api/health HTTP/9.9 garbage\r\n\r\n', 400],
    [`GET / HTTP/1.1\r\nHost: ${bff.authority}\r\nX-Big: ${'x'.repeat(20000)}\r\n\r\n`, 431],
    [`GET /api/health HTTP/1.1\r\nHost: ${bff.authority}\r\nExpect: something\r\nConnection: close\r\n\r\n`, 417],
  ]) {
    const answer = await rawExchange(bff, text);
    assert.match(answer, new RegExp(`^HTTP/1\\.1 ${status} `));
    for (const [name, value] of Object.entries(SECURITY)) assert.ok(answer.toLowerCase().includes(`${name}: ${value}`.toLowerCase()), name);
  }
});

test('the token is in no byte sent to the browser', async () => {
  assert.ok(responses.length > 60);
  for (const answer of responses) {
    assert.ok(!answer.raw.includes(TOKEN));
    assert.ok(!answer.text.includes(TOKEN));
  }
});

test('arguments: loopback literals only, the formal pair together, a plain namespace', () => {
  const ok = (argv) => parseArgs(['--observer-token-file', 't', ...argv]);
  const defaults = ok([]);
  assert.deepEqual(defaults.listen, { host: '127.0.0.1', port: 7789 });
  assert.equal(defaults.config.rsiaUrl, 'http://127.0.0.1:7788');
  assert.deepEqual(defaults.upstream, { host: '127.0.0.1', port: 7788 });
  assert.equal(defaults.config.namespace, 'default');
  assert.equal(defaults.config.formal, null);
  assert.deepEqual(ok(['--listen', '[::1]:9', '--rsia-url', 'http://[::1]:8']).upstream, { host: '::1', port: 8 });
  assert.equal(ok(['--namespace', 'a'.repeat(128)]).config.namespace.length, 128);
  const refused = [
    ['--listen', '0.0.0.0:7789'], ['--listen', '[::]:7789'], ['--listen', 'localhost:7789'], ['--listen', '127.0.0.2:7789'],
    ['--listen', '192.168.0.2:7789'], ['--listen', '127.0.0.1'], ['--listen', '127.0.0.1:0'], ['--listen', '127.0.0.1:65536'],
    ['--listen', '127.0.0.1:07789'], ['--listen', '::1:7789'],
    ['--rsia-url', 'https://127.0.0.1:7788'], ['--rsia-url', 'http://localhost:7788'], ['--rsia-url', 'http://10.0.0.1:7788'],
    ['--rsia-url', 'http://127.0.0.1'], ['--rsia-url', 'http://127.0.0.1:7788/'], ['--rsia-url', 'http://127.0.0.1:7788/x'],
    ['--rsia-url', 'http://u@127.0.0.1:7788'], ['--rsia-url', "http://127.0.0.1:7788'; id; '"],
    ['--namespace', ''], ['--namespace', 'a'.repeat(129)], ['--namespace', "a'b"], ['--namespace', 'a b'], ['--namespace', 'é'],
    ['--formal-socket', '/run/f.sock'], ['--formal-authority-uid', '1'], ['--formal-socket', '', '--formal-authority-uid', '1'],
    ['--formal-socket', '/s', '--formal-authority-uid', '-1'], ['--formal-socket', '/s', '--formal-authority-uid', '4294967296'],
    ['--observer-token', TOKEN], [`--observer-token-file=${TOKEN}`], ['--unknown', 'x'], ['--listen'], ['stray'],
    ['--namespace', 'a', '--namespace', 'b'],
  ];
  for (const argv of refused) assert.throws(() => ok(argv), { code: 'bff_invalid_arguments' }, argv.join(' '));
  assert.throws(() => parseArgs([]), { code: 'bff_invalid_arguments' });
});

test('no argument accepts a token value', () => {
  assert.deepEqual(FLAGS.filter((flag) => flag.includes('token')), ['--observer-token-file']);
  assert.ok(FLAGS.every((flag) => !/(secret|password|bearer|credential)/.test(flag)));
  const source = readFileSync(BFF, 'utf8');
  assert.deepEqual([...new Set(source.match(/--[a-z][a-z-]*token[a-z-]*/g))], ['--observer-token-file']);
});

test('the token file must be a private regular file holding one token', (t) => {
  const dir = scratch(t);
  assert.equal(readObserverToken(tokenFile(dir)), TOKEN);
  assert.equal(readObserverToken(tokenFile(dir, TOKEN, 0o600, 'bare')), TOKEN);
  const link = join(dir, 'link');
  symlinkSync(join(dir, 'bare'), link);
  mkdirSync(join(dir, 'folder'), { mode: 0o600 });
  const refused = [
    link, join(dir, 'folder'), join(dir, 'missing'),
    ...[0o644, 0o640, 0o604, 0o400, 0o700].map((mode) => tokenFile(dir, TOKEN, mode, `mode-${mode}`)),
    ...[['empty', ''], ['short', 'x'.repeat(15)], ['long', 'x'.repeat(4097)], ['two-lines', `${TOKEN}\n\n`], ['crlf', `${TOKEN}\r\n`], ['nul', `${TOKEN}\0`], ['wide', `${TOKEN}é`]]
      .map(([name, content]) => tokenFile(dir, content, 0o600, name)),
  ];
  for (const path of refused) assert.throws(() => readObserverToken(path), { code: 'bff_observer_token_file_invalid' }, path);
  if (process.geteuid() === 0) {
    const foreign = tokenFile(dir, TOKEN, 0o600, 'foreign');
    chownSync(foreign, 12345, 12345);
    assert.throws(() => readObserverToken(foreign), { code: 'bff_observer_token_file_invalid' });
  }
});

// Runs the real command and reports how it ended.
function run(argv, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [BFF, ...argv], { env: { PATH: process.env.PATH, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (chunk) => { stdout += chunk; });
    child.stderr.on('data', (chunk) => { stderr += chunk; });
    const timer = setTimeout(() => child.kill('SIGKILL'), 10_000);
    child.on('close', (status) => { clearTimeout(timer); resolve({ status, stdout, stderr }); });
  });
}

test('each of the five credential variables refuses startup with exit 2', async (t) => {
  assert.deepEqual([...CREDENTIAL_VARIABLES], ['RSIA_ADMIN_TOKEN', 'RSIA_MANAGEMENT_TOKEN', 'RSIA_HOST_TOKEN', 'RSIA_EVALUATOR_TOKEN', 'RSIA_HTTP_TOKEN']);
  const path = tokenFile(scratch(t));
  for (const name of CREDENTIAL_VARIABLES) {
    for (const value of ['secret-value-0123456789', '']) {
      const result = await run(['--observer-token-file', path], { [name]: value });
      assert.equal(result.status, 2, name);
      assert.match(result.stderr, /bff_forbidden_credential_env/);
      assert.ok(!result.stderr.includes('secret-value'));
      assert.equal(result.stdout, '');
    }
  }
});

test('the command exits 2 on a lone formal flag or a bad token file, printing no secret', async (t) => {
  const dir = scratch(t);
  const path = tokenFile(dir);
  for (const argv of [
    ['--observer-token-file', path, '--formal-socket', '/run/f.sock'],
    ['--observer-token-file', path, '--formal-authority-uid', '1001'],
    ['--observer-token-file', tokenFile(dir, TOKEN, 0o644, 'open')],
    ['--observer-token', TOKEN],
    [],
  ]) {
    const result = await run(argv);
    assert.equal(result.status, 2, argv.join(' '));
    assert.ok(!(result.stdout + result.stderr).includes(TOKEN));
  }
});

test('the running command serves, logs no token and ignores proxy settings', async (t) => {
  const dir = scratch(t);
  const mock = await startMockServe({ token: TOKEN });
  t.after(() => mock.close());
  const proxied = [];
  const proxy = createHttpServer((request, response) => { proxied.push(request.url); response.end(); });
  proxy.on('connect', (request, socket) => { proxied.push(request.url); socket.destroy(); });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  t.after(() => proxy.close());
  const port = await new Promise((resolve) => {
    const probe = createNetServer().listen(0, '127.0.0.1', () => { const { port: free } = probe.address(); probe.close(() => resolve(free)); });
  });
  const proxyUrl = `http://127.0.0.1:${proxy.address().port}`;
  const child = spawn(process.execPath, [BFF, '--listen', `127.0.0.1:${port}`, '--rsia-url', mock.url, '--observer-token-file', tokenFile(dir)], {
    env: { PATH: process.env.PATH, NODE_USE_ENV_PROXY: '1', HTTP_PROXY: proxyUrl, http_proxy: proxyUrl, ALL_PROXY: proxyUrl },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  t.after(() => child.kill('SIGKILL'));
  let output = '';
  child.stdout.on('data', (chunk) => { output += chunk; });
  child.stderr.on('data', (chunk) => { output += chunk; });
  for (let i = 0; i < 200 && !output.includes('listening'); i += 1) await new Promise((resolve) => setTimeout(resolve, 25));
  assert.match(output, new RegExp(`listening on http://127\\.0\\.0\\.1:${port}`));
  const bff = { host: '127.0.0.1', port, authority: `127.0.0.1:${port}` };
  assert.equal((await send(bff, { path: '/api/health' })).status, 200);
  mock.override = (_request, response) => response.socket.destroy();
  assert.equal((await send(bff, { path: '/api/health' })).status, 502);
  assert.deepEqual(proxied, []);
  assert.ok(!output.includes(TOKEN));
});
