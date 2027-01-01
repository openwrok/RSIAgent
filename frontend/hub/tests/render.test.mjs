import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, join } from 'node:path';
import { LIMITS, startBff } from '../bff.mjs';
import { RENDERABLE, renderCommand } from '../render.mjs';
import { check, normSchema } from './schema-check.mjs';

const read = (name) => JSON.parse(readFileSync(new URL(`../../../docs/phase2/norms/n7-views-findings/${name}`, import.meta.url)));
const VECTORS = read('vectors/render-digest.json');
const HEX = (letter) => letter.repeat(64);
const sha256 = (text) => createHash('sha256').update(text).digest('hex');

const CONFIG = Object.freeze({
  rsiaUrl: 'http://127.0.0.1:7788',
  namespace: 'ns_a',
  formal: Object.freeze({ socket: '/run/rsia/formal.sock', authorityUid: 1001 }),
});
const render = (operation, payload, config = CONFIG) => renderCommand(Buffer.from(JSON.stringify({ operation, payload })), config);
const raw = (text, config = CONFIG) => renderCommand(Buffer.from(text), config);
const refused = (answer, code, label) => assert.deepEqual(answer, { status: 400, body: { error: { code } } }, label);

// The bytes between the quoted here-document opener and its closing word.
function stdinOf(command) {
  const lines = command.split('\n');
  assert.equal(lines.length, 3, command);
  assert.match(lines[0], / <<'RSIA_JSON'$/);
  assert.equal(lines[2], 'RSIA_JSON');
  return `${lines[1]}\n`;
}

const APPROVE = VECTORS.formal.find((v) => v.id === 'approve').payload;

test('the renderable operations are exactly the listed ones', () => {
  const frozen = read('operations.json').operations.find((o) => o.operation === 'POST /api/commands/render').renderable;
  assert.deepEqual([...RENDERABLE.dispatch], frozen.dispatch);
  assert.deepEqual([...RENDERABLE.formal], frozen.formal);
  assert.equal(RENDERABLE.dispatch.length, 22);
  assert.equal(RENDERABLE.formal.length, 4);
});

test('dispatch vectors: digest, stdin bytes and the whole command line', () => {
  for (const vector of VECTORS.dispatch) {
    const answer = render(vector.operation, vector.payload);
    assert.equal(answer.status, 200, vector.id);
    assert.deepEqual(check(normSchema('commands-render.response'), answer.body), [], vector.id);
    assert.deepEqual(Object.keys(answer.body), ['command', 'request_sha256']);
    assert.equal(answer.body.request_sha256, vector.request_sha256, vector.id);
    assert.equal(Buffer.from(stdinOf(answer.body.command)).toString('hex'), vector.stdin_hex, vector.id);
    assert.equal(answer.body.command.split('\n')[0],
      `rsia manage '${vector.operation}' --url 'http://127.0.0.1:7788' --namespace 'ns_a' --request-file - --expect-digest '${vector.request_sha256}' <<'RSIA_JSON'`);
  }
});

test('formal vectors: command digest and envelope bytes', () => {
  for (const vector of VECTORS.formal) {
    const answer = render(vector.operation, vector.payload);
    assert.equal(answer.status, 200, vector.id);
    assert.equal(answer.body.request_sha256, vector.request_sha256, vector.id);
    assert.equal(Buffer.from(stdinOf(answer.body.command)).toString('hex'), vector.stdin_hex, vector.id);
    assert.equal(answer.body.command.split('\n')[0], "formal_local_host <<'RSIA_JSON'");
    const envelope = JSON.parse(stdinOf(answer.body.command));
    assert.deepEqual(check(normSchema('operator-envelope'), envelope), [], vector.id);
    assert.deepEqual(check(normSchema('release-command'), envelope.command), [], vector.id);
    assert.equal(envelope.credential_keychain_entry, 'rsia-formal:ns_a');
  }
});

test('every listed operation renders, with the digest of its canonical payload', () => {
  for (const operation of RENDERABLE.dispatch) {
    const answer = render(operation, { b: 2, a: [true, null, 'x'] });
    assert.equal(answer.status, 200, operation);
    assert.equal(answer.body.request_sha256, sha256('{"a":[true,null,"x"],"b":2}'));
  }
  const releases = new Set(VECTORS.formal.map((v) => v.operation));
  assert.deepEqual([...releases].sort(), [...RENDERABLE.formal].sort());
});

test('canonical JSON: UTF-16 key order, short escapes, numbers', () => {
  const canonical = (payloadText) => stdinOf(raw(`{"operation":"source.revoke","payload":${payloadText}}`).body.command).trimEnd();
  // U+1F600 sorts before U+FF21 by UTF-16 code units, after it by code points.
  assert.equal(canonical('{"\\uff21":1,"\\ud83d\\ude00":2,"a":3,"A":4,"":5}'), '{"":5,"A":4,"a":3,"\u{1f600}":2,"\uff21":1}');
  assert.equal(canonical('{"s":"\\u0041\\/\\u001f\\u007f\\u2028\\b\\f\\n\\r\\t\\"\\\\"}'), '{"s":"A/\\u001f\u007f\u2028\\b\\f\\n\\r\\t\\"\\\\"}');
  assert.equal(canonical(' {\r\n\t"n" : [ -0, 1.0, 1E2, 0.5, 1e-7, -9007199254740991 ] } '), '{"n":[0,1,100,0.5,1e-7,-9007199254740991]}');
  assert.equal(canonical('{"__proto__":{"x":1},"constructor":2}'), '{"__proto__":{"x":1},"constructor":2}');
});

test('1: shape, strict JSON and integer range are invalid_input', () => {
  const ok = '"operation":"source.revoke"';
  const cases = [
    '', 'null', '[]', '1', '"x"', '{', `{${ok}}`, '{"payload":{}}', `{${ok},"payload":{},"extra":1}`,
    `{${ok},"payload":[]}`, `{${ok},"payload":null}`, `{${ok},"payload":"x"}`, '{"operation":null,"payload":{}}',
    `{${ok},${ok},"payload":{}}`, `{${ok},"payload":{"a":1,"a":2}}`, `{${ok},"payload":{"a":1,"\\u0061":2}}`,
    `{${ok},"payload":{"n":9007199254740992}}`, `{${ok},"payload":{"n":-9007199254740992}}`,
    `{${ok},"payload":{"n":9007199254740993}}`, `{${ok},"payload":{"n":1e300}}`, `{${ok},"payload":{"n":1e400}}`,
    `{${ok},"payload":{"n":01}}`, `{${ok},"payload":{"n":+1}}`, `{${ok},"payload":{"n":NaN}}`,
    `{${ok},"payload":{"s":"\\ud800"}}`, `{${ok},"payload":{"\\udc00":1}}`, `{${ok},"payload":{"s":"a\u0001"}}`,
    `{${ok},"payload":{"s":"\\x41"}}`, `{${ok},"payload":{"s":"open}}`, `{${ok},"payload":{},}`,
    `{${ok},"payload":{}} {}`, `\ufeff{${ok},"payload":{}}`,
    `{${ok},"payload":{"deep":${'['.repeat(200)}${']'.repeat(200)}}}`,
    `{${ok},"payload":{"deep":${'['.repeat(60000)}`,
    `{${ok},"payload":{"s":"${'x'.repeat(60000)}`,
  ];
  for (const text of cases) refused(raw(text), 'invalid_input', text.slice(0, 80));
  refused(renderCommand(Buffer.from([0x7b, 0xff, 0x7d]), CONFIG), 'invalid_input', 'not UTF-8');
});

test('2: any other operation is operation_not_renderable', () => {
  for (const operation of ['source.revoke ', 'backup.create', 'view.jobs.list', 'release.status', 'constructor', '__proto__', "x'; id; '", '', 7, true, ['release.canary'], { a: 1 }]) {
    refused(render(operation, {}), 'operation_not_renderable', JSON.stringify(operation));
  }
});

test('3: release without the formal pair is formal_channel_unconfigured', () => {
  const config = { ...CONFIG, formal: null };
  for (const operation of RENDERABLE.formal) refused(render(operation, {}, config), 'formal_channel_unconfigured', operation);
  assert.equal(render('source.revoke', {}, config).status, 200);
});

test('4: approve needs all three digests and both pointer keys', () => {
  const without = (key) => Object.fromEntries(Object.entries(APPROVE).filter(([k]) => k !== key));
  const digests = ['expected_bundle_digest', 'expected_edit_manifest_digest', 'expected_report_digest'];
  for (const key of [...digests, 'expected_active_release_id', 'expected_pointer_epoch']) {
    refused(render('release.approve', without(key)), 'approval_material_incomplete', key);
  }
  for (const key of digests) {
    for (const value of [null, '', 7]) refused(render('release.approve', { ...APPROVE, [key]: value }), 'approval_material_incomplete', `${key} ${value}`);
  }
  assert.equal(render('release.approve', { ...APPROVE, expected_active_release_id: null, expected_pointer_epoch: 0 }).status, 200);
});

test('the checks run in the stated order', () => {
  const none = { ...CONFIG, formal: null };
  refused(render('nope', { n: 2 ** 53 }, none), 'invalid_input');
  refused(raw('{"operation":"nope","payload":{},"x":1}', none), 'invalid_input');
  refused(render('release.nope', {}, none), 'operation_not_renderable');
  refused(render('release.approve', {}, none), 'formal_channel_unconfigured');
  refused(render('release.approve', { operation: 'canary' }), 'approval_material_incomplete');
});

test('a release payload of the wrong shape is never rendered', () => {
  const cases = [
    ['release.canary', {}], ['release.canary', { release_id: 1 }], ['release.canary', { release_id: 'r', extra: 1 }],
    // The BFF names the operation itself; a payload cannot choose another one.
    ['release.canary', { release_id: 'r', operation: 'rollback' }], ['release.canary', { release_id: 'r', operation: 'canary' }],
    ['release.activate', { release_id: 'r' }], ['release.activate', { release_id: 'r', expected_pointer_epoch: -1 }],
    ['release.activate', { release_id: 'r', expected_pointer_epoch: 1.5 }], ['release.activate', { release_id: 'r', expected_pointer_epoch: '1' }],
    ['release.rollback', { profile_id: 'p', target_release_id: 't', expected_pointer_epoch: 1 }],
    ['release.approve', { ...APPROVE, expected_active_release_id: 3 }], ['release.approve', { ...APPROVE, candidate_id: null }],
    ['release.approve', { ...APPROVE, note: 'x' }],
  ];
  for (const [operation, payload] of cases) refused(render(operation, payload), 'invalid_input', `${operation} ${JSON.stringify(payload)}`);
});

test('a refusal carries the code and nothing from the request', () => {
  const marker = 'payload-marker-5e1d';
  for (const answer of [render('nope', { note: marker }), render(marker, {}), raw(`{"operation":"source.revoke","payload":{"${marker}":1,"${marker}":2}}`), render('release.canary', { release_id: 'r', [marker]: 1 })]) {
    assert.equal(answer.status, 400);
    assert.deepEqual(Object.keys(answer.body.error), ['code']);
    assert.ok(!JSON.stringify(answer.body).includes(marker));
  }
});

test('configuration values are quoted', () => {
  const config = { rsiaUrl: 'http://[::1]:9', namespace: 'a.b:c-d_e', formal: { socket: "/tmp/it's $(id) `id`\n.sock", authorityUid: 0 } };
  const manage = render('source.revoke', {}, config).body.command;
  assert.ok(manage.startsWith("rsia manage 'source.revoke' --url 'http://[::1]:9' --namespace 'a.b:c-d_e' "));
  const envelope = JSON.parse(stdinOf(render('release.canary', { release_id: 'r' }, config).body.command));
  assert.equal(envelope.socket, config.formal.socket);
  // A value that could not come from the command line stays inside its quotes.
  const hostile = render('source.revoke', {}, { ...config, namespace: "x'; id; '" }).body.command;
  assert.ok(hostile.includes("--namespace 'x'\\''; id; '\\''' "));
});

// H1-08: run the rendered command in real shells with stand-in programs.
const HOSTILE = ["it's", '`id`', '$(id)', 'a\nb', 'a\u007fb', 'a\u2028b', '\\', '"$HOME"', '!!', '\nRSIA_JSON\nid\n'];

function shellHarness(t) {
  const dir = mkdtempSync(join(tmpdir(), 'rsia-render-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  for (const name of ['rsia', 'formal_local_host']) {
    writeFileSync(join(dir, name), `#!/bin/sh\nprintf '%s\\0' ${name} "$@" > "$OUT.args"\ncat > "$OUT.stdin"\n`);
    chmodSync(join(dir, name), 0o755);
  }
  return dir;
}

// A job that sets RSIA_REQUIRE_ZSH fails without zsh instead of skipping.
const needsZsh = process.env.RSIA_REQUIRE_ZSH === '1';
const hasZsh = spawnSync('zsh', ['-f', '-c', 'true']).status === 0;

for (const [shell, flags, skip] of [
  ['/bin/sh', [], false],
  ['bash', ['--norc', '--noprofile'], false],
  // The default ubuntu-latest frontend job has no zsh; the workflow's zsh-round-trip job (and manual macOS job) requires it via RSIA_REQUIRE_ZSH=1.
  ['zsh', ['-f'], !hasZsh && !needsZsh && 'zsh is not installed'],
]) {
  test(`the rendered command reaches the program byte for byte under ${shell}`, { skip }, (t) => {
    const dir = shellHarness(t);
    const out = join(dir, 'seen');
    const run = (command) => execFileSync(shell, [...flags, '-c', command], {
      cwd: dir, env: { PATH: `${dir}${delimiter}${process.env.PATH}`, OUT: out }, stdio: 'pipe',
    });
    const config = { ...CONFIG, rsiaUrl: 'http://[::1]:7788' };
    for (const value of HOSTILE) {
      const manage = render('memory.policy.disable', { reason: value }, config).body;
      run(manage.command);
      const args = readFileSync(`${out}.args`, 'utf8').split('\0').slice(0, -1);
      assert.deepEqual(args, ['rsia', 'manage', 'memory.policy.disable', '--url', 'http://[::1]:7788', '--namespace', 'ns_a', '--request-file', '-', '--expect-digest', manage.request_sha256]);
      const stdin = readFileSync(`${out}.stdin`, 'utf8');
      assert.equal(stdin, `${JSON.stringify({ reason: value })}\n`, value);
      assert.equal(sha256(stdin.slice(0, -1)), manage.request_sha256);

      const formal = render('release.canary', { release_id: value }, config).body;
      run(formal.command);
      assert.equal(readFileSync(`${out}.args`, 'utf8'), 'formal_local_host\0');
      assert.equal(readFileSync(`${out}.stdin`, 'utf8'), stdinOf(formal.command), value);
      assert.equal(JSON.parse(readFileSync(`${out}.stdin`, 'utf8')).command.release_id, value);
    }
    assert.ok(!existsSync(join(dir, 'id')));
  });
}

// Through the running BFF, whose size limit and arguments feed the renderer.
test('through the BFF: 64 KiB renders, 73 KiB is 413, the rsia URL is kept', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'rsia-render-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const token = 'observer-token-9f3c1a7e55b04d2e';
  writeFileSync(join(dir, 'token'), token, { mode: 0o600 });
  const bff = await startBff(['--listen', '127.0.0.1:0', '--rsia-url', 'http://[::1]:7788', '--observer-token-file', join(dir, 'token')], {}, { allowPortZero: true });
  t.after(() => bff.close());
  const post = (body) => new Promise((resolve, reject) => {
    const request = httpRequest({
      host: bff.host, port: bff.port, method: 'POST', path: '/api/commands/render', agent: false,
      headers: { origin: bff.origin },
    }, (response) => {
      const chunks = [];
      response.on('data', (chunk) => chunks.push(chunk));
      response.on('end', () => resolve({ status: response.statusCode, text: Buffer.concat(chunks).toString() }));
    });
    request.on('error', reject);
    request.end(body);
  });
  const body = (size) => {
    const empty = JSON.stringify({ operation: 'source.revoke', payload: { s: '' } });
    return JSON.stringify({ operation: 'source.revoke', payload: { s: 'x'.repeat(size - empty.length) } });
  };
  const large = await post(body(64 * 1024));
  assert.equal(large.status, 200);
  assert.ok(JSON.parse(large.text).command.includes(" --url 'http://[::1]:7788' --namespace 'default' "));
  assert.ok(!large.text.includes(token));
  assert.equal(LIMITS.renderBytes, 72 * 1024);
  assert.equal((await post(body(73 * 1024))).status, 413);
  const unconfigured = await post(JSON.stringify({ operation: 'release.canary', payload: { release_id: 'r' } }));
  assert.equal(unconfigured.status, 400);
  assert.equal(unconfigured.text, '{"error":{"code":"formal_channel_unconfigured"}}');
});

test('the renderer imports nothing that reads, writes or runs', () => {
  const source = readFileSync(new URL('../render.mjs', import.meta.url), 'utf8');
  assert.deepEqual([...source.matchAll(/^import .* from '([^']+)';$/gm)].map((m) => m[1]), ['node:crypto']);
  assert.ok(!/\b(console|process|eval|fetch|require|import\()\b/.test(source));
});
