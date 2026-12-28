import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startBff } from '../bff.mjs';
import { H1_PAGES, PAGES, start } from '../static/app.mjs';
import { fakeDocument } from './fake-dom.mjs';
import { RESPONSES, startMockServe } from './mock-serve.mjs';
import { check, normSchema } from './schema-check.mjs';

const TOKEN = 'observer-token-9f3c1a7e55b04d2e';
const HEX = 'a'.repeat(64);
const STATIC = new URL('../static/', import.meta.url);

async function setup(t) {
  const dir = mkdtempSync(join(tmpdir(), 'rsia-pages-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  writeFileSync(join(dir, 'token'), TOKEN, { mode: 0o600 });
  const mock = await startMockServe({ token: TOKEN });
  t.after(() => mock.close());
  const bff = await startBff(
    ['--listen', '127.0.0.1:0', '--rsia-url', mock.url, '--observer-token-file', join(dir, 'token'), '--formal-socket', '/run/f.sock', '--formal-authority-uid', '1001'],
    {},
    { allowPortZero: true },
  );
  t.after(() => bff.close());

  const document = fakeDocument(new URL('index.html', STATIC));
  const calls = [];
  const running = new Set();
  // What a browser adds to the page's requests: the Origin of a same-origin POST.
  const browser = (path, options) => {
    calls.push({ path, options });
    const request = fetch(bff.origin + path, { ...options, headers: { ...options.headers, origin: bff.origin } })
      .then(async (response) => {
        const body = await response.text();
        assert.ok(!body.includes(TOKEN));
        return new Response(body, { status: response.status });
      });
    running.add(request);
    return request;
  };
  // Waits until every request, and what follows from it, is done.
  const settle = async () => {
    for (let size = -1; size !== running.size;) {
      size = running.size;
      await Promise.allSettled([...running]);
      for (let i = 0; i < 5; i += 1) await new Promise((resolve) => setImmediate(resolve));
    }
  };
  start({ document, fetch: browser });

  const $ = (id) => document.getElementById(id);
  const tab = (title) => $('views').children.find((node) => node.textContent === title);
  const open = async (title) => { tab(title).click(); await settle(); };
  const submit = async (values = {}) => {
    for (const input of $('filters').find('input')) input.value = values[input.name] ?? '';
    let prevented = false;
    $('filters').onsubmit({ preventDefault: () => { prevented = true; } });
    assert.ok(prevented);
    await settle();
  };
  const press = async (root, label) => {
    const found = root.find('button').find((node) => node.textContent === label);
    assert.ok(found, label);
    found.click();
    await settle();
  };
  const pairs = (node) => {
    const [terms, values] = [node.find('dt'), node.find('dd')];
    return Object.fromEntries(terms.map((term, i) => [term.textContent, values[i].textContent]));
  };
  // Answers one view with `body`; the others stay as they are.
  const answer = (bodies) => {
    mock.override = (request, response) => {
      const name = request.url.slice('/v1/manage/'.length);
      const body = typeof bodies === 'function' ? bodies(name, JSON.parse(request.body)) : bodies[name];
      response.writeHead(200);
      response.end(JSON.stringify(body ?? RESPONSES[name]));
    };
  };
  return { mock, bff, $, open, submit, press, pairs, answer, calls, settle };
}

const page = (items, extra = {}) => ({ items, next_cursor: null, as_of_ms: 1, ...extra });
const pending = RESPONSES['view.candidates.pending'].items[0];
const complete = { ...pending, report_id: 'rep-1', report_digest: HEX };
const VALUES = { candidate_id: 'cand-1', profile_id: 'base', query: 'q' };

test('the nine H-1 views and the Findings view render against the stand-in', async (t) => {
  const hub = await setup(t);
  assert.equal(H1_PAGES.length, 9);
  assert.equal(PAGES.length, 10);
  assert.deepEqual(hub.$('views').children.map((node) => node.textContent), PAGES.map((p) => p.title));
  for (const entry of PAGES) {
    hub.mock.requests.length = 0;
    await hub.open(entry.title);
    if (entry.required) {
      assert.equal(hub.mock.requests.length, 0, entry.view);
      await hub.submit();
      assert.match(hub.$('status').textContent, /^Fill in: /);
      assert.equal(hub.mock.requests.length, 0);
      await hub.submit(VALUES);
    }
    assert.deepEqual(hub.mock.requests.map((r) => r.url), [`/v1/manage/${entry.view}`]);
    assert.deepEqual(JSON.parse(hub.mock.requests[0].body), Object.fromEntries((entry.required ?? []).map((k) => [k, VALUES[k]])));
    const items = RESPONSES[entry.view].items.length;
    assert.equal(hub.$('items').children.length, items, entry.view);
    assert.equal(hub.$('status').textContent, items ? `${items} shown` : 'Nothing to show', entry.view);
    assert.equal(hub.$('note').textContent !== '', Boolean(entry.unfixed));
  }
});

test('next page sends the cursor and keeps the filters', async (t) => {
  const hub = await setup(t);
  hub.answer((name, body) => page([{ job_id: body.cursor ? 'second' : 'first', created_at: 1 }], { next_cursor: body.cursor ? null : 'cursor-1' }));
  await hub.open('Jobs');
  await hub.submit({ operation: 'source.revoke' });
  await hub.press(hub.$('pager'), 'Next page');
  assert.deepEqual(JSON.parse(hub.mock.requests.at(-1).body), { operation: 'source.revoke', cursor: 'cursor-1' });
  assert.equal(hub.pairs(hub.$('items')).job_id, 'second');
  assert.equal(hub.$('pager').children.length, 0);
});

test('revoked and unreadable entries show their id and state only', async (t) => {
  const hub = await setup(t);
  const leak = { id: 'x-1', state: 'revoked', bundle_digest: HEX, content_prefix: 'withdrawn text', report_digest: HEX, report_id: 'r' };
  hub.answer({
    'view.candidates.pending': page([leak]),
    'view.releases.chain': page([leak, { ...leak, state: 'unreadable' }], { pointer: { active_release_id: null, epoch: 0 }, uncertified: null }),
  });
  await hub.open('Pending candidates');
  assert.equal(hub.$('items').textContent, 'idx-1staterevoked');
  assert.equal(hub.$('items').find('button').length, 0);
  await hub.open('Release chain');
  await hub.submit({ profile_id: 'base' });
  assert.equal(hub.$('items').textContent, 'idx-1staterevokedidx-1stateunreadable');
  assert.equal(hub.$('items').find('button').length, 0);
});

test('certification is stated only for false; null is not certified', async (t) => {
  const hub = await setup(t);
  for (const [value, text] of [[false, 'certified'], [true, 'NOT certified'], [null, 'not applicable (this pointer has no host class)'], [undefined, 'unknown'], [0, 'unknown']]) {
    hub.answer({ 'view.releases.chain': page([], { pointer: { active_release_id: 'rel-1', epoch: 2 }, uncertified: value, truncated: true }) });
    await hub.open('Release chain');
    await hub.submit({ profile_id: 'base' });
    const shown = hub.pairs(hub.$('summary'));
    assert.equal(shown.certification, text, String(value));
    assert.equal(shown['active release'], 'rel-1');
    assert.ok(shown.truncated);
  }
});

test('approval is offered only with a complete formal report', async (t) => {
  const hub = await setup(t);
  for (const missing of [{ report_digest: null }, { report_digest: '' }, { report_id: null }, { bundle_digest: undefined }, { edit_manifest_digest: '' }]) {
    hub.answer({ 'view.candidates.pending': page([{ ...complete, ...missing }]) });
    await hub.open('Pending candidates');
    assert.equal(hub.$('items').find('button').length, 0, JSON.stringify(missing));
    assert.match(hub.$('items').textContent, /nothing to approve/);
  }
});

test('the approval command binds the digests and the pointer shown beside it', async (t) => {
  const hub = await setup(t);
  for (const active of ['rel-7', null]) {
    hub.answer({
      'view.candidates.pending': page([complete]),
      'view.releases.chain': page([], { pointer: { active_release_id: active, epoch: 5 }, uncertified: null }),
    });
    await hub.open('Pending candidates');
    await hub.press(hub.$('items'), 'Show approval command');
    const sent = JSON.parse(hub.calls.at(-1).options.body);
    assert.deepEqual(sent, {
      operation: 'release.approve',
      payload: {
        candidate_id: 'cand-1', report_id: 'rep-1', expected_bundle_digest: HEX, expected_edit_manifest_digest: HEX,
        expected_report_digest: HEX, expected_active_release_id: active, expected_pointer_epoch: 5,
      },
    });
    const panel = hub.$('command').textContent;
    assert.match(panel, active ? /Supersedes release rel-7 \(pointer epoch 5\)/ : /There is no active release \(pointer epoch 5\)/);
    assert.match(hub.$('command').find('pre')[0].textContent, /^formal_local_host <<'RSIA_JSON'\n/);
    assert.match(panel, /shell history/);
    assert.ok(!panel.includes('not shown'));
  }
});

test('no command without a readable pointer, and characters not shown are named', async (t) => {
  const hub = await setup(t);
  hub.answer({
    'view.candidates.pending': page([complete]),
    'view.releases.chain': page([], { pointer: { active_release_id: 'r', epoch: 2 ** 60 }, uncertified: null }),
  });
  await hub.open('Pending candidates');
  await hub.press(hub.$('items'), 'Show approval command');
  assert.equal(hub.$('command').textContent, 'No command: the release pointer could not be read');

  hub.answer({
    'view.candidates.pending': page([{ ...complete, candidate_id: 'c\u202e\u007f' }]),
    'view.releases.chain': page([], { pointer: { active_release_id: null, epoch: 0 }, uncertified: null }),
  });
  await hub.open('Pending candidates');
  await hub.press(hub.$('items'), 'Show approval command');
  assert.match(hub.$('command').textContent, /not shown: U\+202E, U\+007F/);
});

test('release commands follow the state of each release', async (t) => {
  const hub = await setup(t);
  const release = RESPONSES['view.releases.chain'].items[0];
  hub.answer({
    'view.releases.chain': page(['approved', 'canary', 'active', 'superseded', 'rolled_back'].map((state) => ({ ...release, id: `rel-${state}`, state })),
      { pointer: { active_release_id: 'rel-active', epoch: 4 }, uncertified: null }),
  });
  await hub.open('Release chain');
  await hub.submit({ profile_id: 'base' });
  assert.deepEqual(hub.$('items').find('button').map((b) => b.textContent), ['Show canary command', 'Show activation command', 'Show rollback command']);
  await hub.press(hub.$('items'), 'Show canary command');
  assert.deepEqual(JSON.parse(hub.calls.at(-1).options.body), { operation: 'release.canary', payload: { release_id: 'rel-approved' } });
  await hub.press(hub.$('items'), 'Show activation command');
  assert.deepEqual(JSON.parse(hub.calls.at(-1).options.body), { operation: 'release.activate', payload: { release_id: 'rel-canary', expected_pointer_epoch: 4 } });
});

const chainOf = (items, pointer) => page(items, { pointer, uncertified: null });

test('the rollback command takes the digest of the target row and the pointer of the same read', async (t) => {
  const hub = await setup(t);
  const release = RESPONSES['view.releases.chain'].items[0];
  const target = { ...release, id: 'rel-0', state: 'superseded', environment_digest: 'd'.repeat(64), delivery_environment_digest: 'e'.repeat(64) };
  const current = { ...release, id: 'rel-1', state: 'active', environment_digest: 'c'.repeat(64) };
  hub.answer({ 'view.releases.chain': chainOf([current, target], { active_release_id: 'rel-1', epoch: 6 }) });
  await hub.open('Release chain');
  await hub.submit({ profile_id: 'base' });
  const reads = hub.mock.requests.length;
  await hub.press(hub.$('items'), 'Show rollback command');
  assert.equal(hub.mock.requests.length, reads, 'nothing is read again');
  assert.deepEqual(JSON.parse(hub.calls.at(-1).options.body), {
    operation: 'release.rollback',
    payload: { profile_id: 'base', target_release_id: 'rel-0', expected_pointer_epoch: 6, environment_digest: 'd'.repeat(64) },
  });
  const panel = hub.$('command').textContent;
  assert.ok(panel.includes(`target release rel-0 (pointer epoch 6, environment ${'d'.repeat(64)})`), panel);
  assert.match(hub.$('command').find('pre')[0].textContent, /^formal_local_host <<'RSIA_JSON'\n/);
});

test('without the values there is no rollback command, and the reason is shown', async (t) => {
  const hub = await setup(t);
  const release = RESPONSES['view.releases.chain'].items[0];
  const target = { ...release, id: 'rel-0', state: 'superseded' };
  const live = { active_release_id: 'rel-1', epoch: 6 };
  for (const [item, pointer, reason] of [
    [{ ...target, environment_digest: undefined }, live, /environment_digest is not in the view/],
    [{ ...target, environment_digest: '' }, live, /environment_digest is not in the view/],
    [{ ...target, environment_digest: null }, live, /environment_digest is not in the view/],
    [{ ...target, profile_id: undefined }, live, /profile_id is not in the view/],
    [target, { active_release_id: null, epoch: 6 }, /no active release/],
    [target, { active_release_id: 'rel-0', epoch: 6 }, /already the active release/],
    [target, { active_release_id: 'rel-1', epoch: 2 ** 60 }, /pointer could not be read/],
  ]) {
    hub.answer({ 'view.releases.chain': chainOf([item], pointer) });
    await hub.open('Release chain');
    await hub.submit({ profile_id: 'base' });
    assert.equal(hub.$('items').find('button').length, 0, String(reason));
    assert.match(hub.$('items').textContent, /No rollback command: /);
    assert.match(hub.$('items').textContent, reason);
  }
  // The engine rolls back only to a superseded release.
  hub.answer({ 'view.releases.chain': chainOf([{ ...target, state: 'rolled_back' }, { ...target, state: 'active' }], live) });
  await hub.open('Release chain');
  await hub.submit({ profile_id: 'base' });
  assert.equal(hub.$('items').find('button').length, 0);
});

test('server text stays text, and requests carry nothing in the address', async (t) => {
  const hub = await setup(t);
  const markup = '<img src=x onerror=alert(1)>';
  hub.answer({ 'view.jobs.list': page([{ job_id: markup, created_at: 1 }]) });
  await hub.open('Jobs');
  assert.equal(hub.pairs(hub.$('items')).job_id, markup);
  assert.equal(hub.$('items').find('img').length, 0);
  await hub.submit({ operation: 'secret-filter-value' });
  for (const { path, options } of hub.calls) {
    assert.match(path, /^\/api\/(view\/view\.[a-z.]+|commands\/render)$/);
    assert.equal(options.method, 'POST');
    // Any other fetch mode would send "Origin: null" under this referrer policy.
    assert.equal(options.mode, undefined);
  }
});

test('failures show the status and code, and clear what was listed', async (t) => {
  const hub = await setup(t);
  await hub.open('Candidates');
  assert.ok(hub.$('items').children.length > 0);
  hub.mock.override = (_request, response) => { response.writeHead(403); response.end('{"error":{"code":"forbidden"}}'); };
  await hub.open('Jobs');
  assert.equal(hub.$('status').textContent, 'Request failed: 403 forbidden');
  assert.equal(hub.$('items').children.length, 0);
  hub.mock.override = (_request, response) => { response.writeHead(307); response.end(); };
  await hub.open('Reports');
  assert.equal(hub.$('status').textContent, 'Request failed: 502');
});

test('a late answer for another view is dropped', async (t) => {
  const hub = await setup(t);
  const held = [];
  hub.mock.override = (request, response) => {
    const name = request.url.slice('/v1/manage/'.length);
    const reply = () => { response.writeHead(200); response.end(JSON.stringify(RESPONSES[name])); };
    if (name === 'view.candidates.list') held.push(reply);
    else reply();
  };
  const tabs = hub.$('views').children;
  tabs.find((node) => node.textContent === 'Candidates').click();
  while (!held.length) await new Promise((resolve) => setTimeout(resolve, 5));
  tabs.find((node) => node.textContent === 'Jobs').click();
  held[0]();
  await hub.settle();
  assert.equal(hub.pairs(hub.$('items')).job_id, 'job-1');
});

test('the BFF serves the page files, which refer to nothing outside', async (t) => {
  const hub = await setup(t);
  for (const [path, file] of [['/', 'index.html'], ['/static/app.mjs', 'app.mjs'], ['/static/app.css', 'app.css']]) {
    const response = await fetch(hub.bff.origin + path);
    assert.equal(response.status, 200, path);
    const source = readFileSync(new URL(file, STATIC), 'utf8');
    assert.equal(await response.text(), source);
    assert.ok(!/https?:|["'(]\/\/|@import|url\(/.test(source), file);
    assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|localStorage|sessionStorage|console\.|location\.|pushState|replaceState/.test(source), file);
  }
  const html = readFileSync(new URL('index.html', STATIC), 'utf8');
  assert.ok(!/<style|\sstyle=|\son[a-z]+=|<script(?![^>]*\ssrc=)|<form[^>]*\saction=/.test(html));
});

test('findings page lists, filters with typed include_acked, paginates and shows truncated kinds', async (t) => {
  const hub = await setup(t);
  const first = {
    finding_key: '1'.repeat(32), kind: 'budget_low', severity: 'warn', subject_id: 'scope.dev',
    occurrence: 'auth-1', summary: 'billing_scope scope.dev used 85% of limit',
    since_ms: 1000, acked: false, ack: null,
  };
  const second = { ...first, finding_key: '2'.repeat(32), occurrence: 'auth-2' };
  hub.answer((name, body) => {
    assert.equal(name, 'view.findings.list');
    if (body.cursor === 'cur-findings-1') return page([second], { truncated_kinds: [] });
    return page([first], { next_cursor: 'cur-findings-1', truncated_kinds: ['budget_low', 'job_blocked'] });
  });
  await hub.open('Findings');
  assert.equal(hub.pairs(hub.$('summary'))['truncated kinds'], 'budget_low, job_blocked');
  assert.equal(hub.pairs(hub.$('items')).finding_key, '1'.repeat(32));

  // Invalid boolean string is refused client-side before sending.
  const beforeInvalid = hub.mock.requests.length;
  await hub.submit({ include_acked: 'yes' });
  assert.equal(hub.mock.requests.length, beforeInvalid);
  assert.match(hub.$('status').textContent, /include_acked/);

  await hub.submit({ severity: 'warn', kind: 'budget_low', include_acked: 'false' });
  assert.deepEqual(JSON.parse(hub.mock.requests.at(-1).body), {
    severity: 'warn', kind: 'budget_low', include_acked: false,
  });
  await hub.press(hub.$('pager'), 'Next page');
  assert.deepEqual(JSON.parse(hub.mock.requests.at(-1).body), {
    severity: 'warn', kind: 'budget_low', include_acked: false, cursor: 'cur-findings-1',
  });
  assert.equal(hub.pairs(hub.$('items')).finding_key, '2'.repeat(32));

  await hub.submit({ include_acked: 'true' });
  assert.deepEqual(JSON.parse(hub.mock.requests.at(-1).body), { include_acked: true });
});

test('findings page renders findings.ack without executing it and warns about shell history', async (t) => {
  const hub = await setup(t);
  const item = RESPONSES['view.findings.list'].items[0];
  await hub.open('Findings');
  const readsBefore = hub.mock.requests.length;
  await hub.press(hub.$('items'), 'Show acknowledge command');
  // Never calls serve for findings.ack; only calls /api/commands/render.
  assert.equal(hub.mock.requests.length, readsBefore);
  assert.equal(hub.calls.at(-1).path, '/api/commands/render');
  assert.deepEqual(JSON.parse(hub.calls.at(-1).options.body), {
    operation: 'findings.ack',
    payload: {
      request_key: `fack-${item.finding_key}`,
      finding_key: item.finding_key,
    },
  });
  assert.deepEqual(check(normSchema('findings-ack.request'), JSON.parse(hub.calls.at(-1).options.body).payload), []);
  const pre = hub.$('command').find('pre')[0].textContent;
  assert.match(pre, /^rsia manage 'findings\.ack' --url 'http:\/\/127\.0\.0\.1:\d+' --namespace 'default' --request-file - --expect-digest '[0-9a-f]{64}' <<'RSIA_JSON'\n/);
  assert.ok(!pre.includes(TOKEN));
  assert.ok(!pre.includes('"note"'));
  const panelText = hub.$('command').textContent;
  assert.match(panelText, /shell history/);
  assert.match(panelText, /note is stored as a digest/i);
  assert.match(panelText, /in clear/i);

  // With a note, note is included in payload; over 512 UTF-8 bytes is refused.
  const noteInput = hub.$('items').find('input').find((n) => n.name === 'note');
  assert.ok(noteInput);
  noteInput.value = 'reviewed budget spike';
  await hub.press(hub.$('items'), 'Show acknowledge command');
  assert.deepEqual(JSON.parse(hub.calls.at(-1).options.body), {
    operation: 'findings.ack',
    payload: {
      request_key: `fack-${item.finding_key}`,
      finding_key: item.finding_key,
      note: 'reviewed budget spike',
    },
  });
  assert.deepEqual(check(normSchema('findings-ack.request'), JSON.parse(hub.calls.at(-1).options.body).payload), []);

  // 512 UTF-8 bytes exactly is accepted (170*3 + 2 = 512).
  noteInput.value = '字'.repeat(170) + 'ab';
  await hub.press(hub.$('items'), 'Show acknowledge command');
  assert.equal(JSON.parse(hub.calls.at(-1).options.body).payload.note, '字'.repeat(170) + 'ab');
  assert.deepEqual(check(normSchema('findings-ack.request'), JSON.parse(hub.calls.at(-1).options.body).payload), []);

  // 171 three-byte CJK characters = 513 UTF-8 bytes > 512 -> refused without calling render.
  const callsBeforeOversize = hub.calls.length;
  noteInput.value = '字'.repeat(171);
  await hub.press(hub.$('items'), 'Show acknowledge command');
  assert.equal(hub.calls.length, callsBeforeOversize);
  assert.match(hub.$('command').textContent, /512 bytes/);

  // Control/bidi characters in note trigger the unseen-characters warning.
  noteInput.value = 'ok\u202e\u007f';
  await hub.press(hub.$('items'), 'Show acknowledge command');
  assert.match(hub.$('command').textContent, /not shown: U\+202E, U\+007F/);
  // Serve still received zero findings.ack calls.
  assert.ok(hub.mock.requests.every((r) => r.url === '/v1/manage/view.findings.list'));
});

test('findings page omits acknowledge button for acked, non-ackable, or missing-key items', async (t) => {
  const hub = await setup(t);
  const base = RESPONSES['view.findings.list'].items[0];
  hub.answer({
    'view.findings.list': page([
      { ...base, finding_key: 'a'.repeat(32), acked: true, ack: { actor: 'admin', created_at_ms: 5 } },
      { ...base, finding_key: 'b'.repeat(32), kind: 'dev_channel_active', severity: 'info', acked: false, ack: null },
      { ...base, finding_key: 'c'.repeat(32), kind: 'policy_unverified_benefit', severity: 'info', acked: false, ack: null },
      { ...base, finding_key: '', acked: false, ack: null },
      { id: 'run-revoked', state: 'revoked', summary: 'secret leaked body' },
    ], { truncated_kinds: [] }),
  });
  await hub.open('Findings');
  assert.equal(hub.$('items').find('button').length, 0);
  assert.equal(hub.$('items').find('input').length, 0);
  const text = hub.$('items').textContent;
  assert.match(text, /Already acknowledged/);
  assert.match(text, /always listed/);
  assert.ok(!text.includes('secret leaked body'));

  // Hostile markup in finding fields remains plain text with zero injected elements.
  const markup = '<script>alert(1)</script>';
  hub.answer({
    'view.findings.list': page([{ ...base, summary: markup, subject_id: markup }], { truncated_kinds: [] }),
  });
  await hub.open('Findings');
  assert.equal(hub.pairs(hub.$('items')).summary, markup);
  assert.equal(hub.$('items').find('script').length, 0);
});
