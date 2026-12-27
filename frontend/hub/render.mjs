// Terminal command rendering for POST /api/commands/render (plan2:RV-121,
// plan2:RV-128). A pure function: it reads, writes and runs nothing. The
// operator runs the returned command; the Hub never does.
import { createHash } from 'node:crypto';

export const RENDERABLE = Object.freeze({
  dispatch: Object.freeze([
    'budget.root.authorize',
    'budget.root.amend',
    'budget.stage_plan.bind',
    'service.register',
    'service.routing.bind',
    'source.revoke',
    'development.control.register',
    'development.edit_template.register',
    'development.improver_patch.register',
    'optimization.source_selection.grant',
    'memory.bank.create',
    'memory.bank.configure',
    'memory.bank.archive',
    'memory.records.archive',
    'memory.cleanup.run',
    'memory.records.correct',
    'memory.taint.trace',
    'memory.policy.enable',
    'memory.policy.disable',
    'dev.channel.enable',
    'dev.channel.disable',
    'findings.ack',
  ]),
  formal: Object.freeze(['release.approve', 'release.canary', 'release.activate', 'release.rollback']),
});

const text = (value) => typeof value === 'string';
const textOrNull = (value) => value === null || typeof value === 'string';
const epoch = (value) => Number.isInteger(value) && value >= 0;

// The fields of each formal command, without `operation`.
const FORMAL_FIELDS = {
  'release.approve': {
    candidate_id: text,
    report_id: text,
    expected_bundle_digest: text,
    expected_edit_manifest_digest: text,
    expected_report_digest: text,
    expected_active_release_id: textOrNull,
    expected_pointer_epoch: epoch,
  },
  'release.canary': { release_id: text },
  'release.activate': { release_id: text, expected_pointer_epoch: epoch },
  'release.rollback': { profile_id: text, target_release_id: text, expected_pointer_epoch: epoch, environment_digest: text },
};
const APPROVAL_DIGESTS = ['expected_bundle_digest', 'expected_edit_manifest_digest', 'expected_report_digest'];
const APPROVAL_KEYS = ['expected_active_release_id', 'expected_pointer_epoch'];

const DELIMITER = 'RSIA_JSON';
const MAX_DEPTH = 128;

const isObject = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

// Sticky tokens. The string pattern is unrolled so that it cannot backtrack.
const SPACE = /[ \t\n\r]*/y;
const STRING = /"[^"\\\u0000-\u001f]*(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})[^"\\\u0000-\u001f]*)*"/y;
const NUMBER = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const LITERAL = /true|false|null/y;

// JSON.parse keeps the last of two equal keys and rounds large integers, so
// the request is read here: duplicate keys, unpaired surrogates, integers
// beyond 2^53-1 and nesting past MAX_DEPTH all throw.
function parseStrict(source) {
  let at = 0;
  const take = (pattern) => {
    pattern.lastIndex = at;
    const match = pattern.exec(source);
    if (match) at = pattern.lastIndex;
    return match?.[0];
  };
  const fail = () => {
    throw new SyntaxError('invalid JSON');
  };
  const skip = (character) => {
    take(SPACE);
    if (source[at] !== character) return false;
    at += 1;
    return true;
  };
  const string = () => {
    const value = JSON.parse(take(STRING) ?? fail());
    return value.isWellFormed() ? value : fail();
  };
  const value = (depth) => {
    take(SPACE);
    const opening = source[at];
    if (opening === '"') return string();
    if (opening === '{' || opening === '[') {
      if (depth >= MAX_DEPTH) fail();
      at += 1;
      const object = opening === '{';
      const result = object ? Object.create(null) : [];
      const closing = object ? '}' : ']';
      if (skip(closing)) return result;
      do {
        if (object) {
          take(SPACE);
          const key = string();
          if (Object.hasOwn(result, key) || !skip(':')) fail();
          result[key] = value(depth + 1);
        } else {
          result.push(value(depth + 1));
        }
      } while (skip(','));
      return skip(closing) ? result : fail();
    }
    const literal = take(LITERAL);
    if (literal) return JSON.parse(literal);
    const token = take(NUMBER) ?? fail();
    const number = Number(token);
    if (!Number.isFinite(number)) fail();
    if (Number.isInteger(number) && !Number.isSafeInteger(number)) fail();
    return number;
  };
  const result = value(0);
  take(SPACE);
  return at === source.length ? result : fail();
}

// JCS (RFC 8785): keys in UTF-16 code unit order, which is how sort() compares;
// JSON.stringify already writes strings and numbers in the required form.
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (!isObject(value)) return JSON.stringify(value);
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
}

const sha256 = (value) => createHash('sha256').update(value, 'utf8').digest('hex');

// One shell word, whatever the value holds.
const quote = (value) => `'${value.replaceAll("'", "'\\''")}'`;

// The body is one line of canonical JSON, which starts with "{" and so cannot
// equal the delimiter; the quoted delimiter stops all expansion. No newline
// follows the closing word, so pasting the command does not run it.
const hereDocument = (command, line) => `${command} <<'${DELIMITER}'\n${line}\n${DELIMITER}`;

const refuse = (code) => ({ status: 400, body: { error: { code } } });

const rendered = (command, digest) => ({ status: 200, body: { command, request_sha256: digest } });

export function renderCommand(rawBody, config) {
  // 1. Exactly {operation, payload}, payload an object, integers in range.
  let request;
  try {
    request = parseStrict(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(rawBody));
  } catch {
    return refuse('invalid_input');
  }
  if (!isObject(request) || Object.keys(request).sort().join() !== 'operation,payload') return refuse('invalid_input');
  const { operation, payload } = request;
  if (operation === null || !isObject(payload)) return refuse('invalid_input');

  // 2. A listed operation.
  if (RENDERABLE.dispatch.includes(operation)) {
    const line = canonical(payload);
    const digest = sha256(line);
    const command = `rsia manage ${quote(operation)} --url ${quote(config.rsiaUrl)} --namespace ${quote(config.namespace)}`
      + ` --request-file - --expect-digest ${quote(digest)}`;
    return rendered(hereDocument(command, line), digest);
  }
  if (!RENDERABLE.formal.includes(operation)) return refuse('operation_not_renderable');

  // 3. A formal command needs the formal channel.
  if (config.formal === null) return refuse('formal_channel_unconfigured');

  // 4. An approval binds all three digests and the pointer the approver saw.
  if (operation === 'release.approve') {
    const incomplete = APPROVAL_DIGESTS.some((key) => !text(payload[key]) || payload[key] === '')
      || APPROVAL_KEYS.some((key) => !Object.hasOwn(payload, key));
    if (incomplete) return refuse('approval_material_incomplete');
  }
  // Only the command's own fields; `operation` comes from the request.
  const fields = FORMAL_FIELDS[operation];
  const exact = Object.keys(payload).length === Object.keys(fields).length
    && Object.entries(fields).every(([key, valid]) => Object.hasOwn(payload, key) && valid(payload[key]));
  if (!exact) return refuse('invalid_input');

  const formalCommand = { ...payload, operation: operation.slice('release.'.length) };
  const digest = sha256(canonical(formalCommand));
  const envelope = {
    operation: 'operator',
    socket: config.formal.socket,
    expected_authority_uid: config.formal.authorityUid,
    credential_keychain_entry: `rsia-formal:${config.namespace}`,
    expected_command_sha256: digest,
    command: formalCommand,
  };
  return rendered(hereDocument('formal_local_host', canonical(envelope)), digest);
}
