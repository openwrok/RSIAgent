// Stand-in for `rsia serve`: GET /v2/health and the thirteen view operations.
// Also used by hand:  node frontend/hub/tests/mock-serve.mjs <port> <token>
import { createServer } from 'node:http';
import { pathToFileURL } from 'node:url';

const HEX = 'a'.repeat(64);
const page = (items, extra = {}) => ({ items, next_cursor: null, as_of_ms: 1_800_000_000_000, ...extra });
const candidate = {
  candidate_id: 'cand-1', parent_digest: HEX, bundle_digest: HEX, edit_manifest_digest: HEX,
  report_id: null, report_digest: null, profile_id: 'base', proposer_actor: 'worker', created_at_ms: 1,
};
const release = {
  id: 'rel-1', schema_version: 'rsia.persistent_release.v1', candidate_id: 'cand-1', bundle_digest: HEX,
  environment_digest: HEX, profile_id: 'base', parent_digest: HEX, baseline_bundle_digest: HEX,
  report_id: 'rep-1', report_digest: HEX, proposer_actor: 'worker', evaluator_actor: 'judge',
  approved_by: 'admin', expected_parent_release_id: null, expected_pointer_epoch: 0, state: 'active',
  approval_presence: 'enforced', canary_presence: 'unenforced', activate_presence: 'unenforced',
  edit_manifest_digest: HEX,
};

const finding = {
  finding_key: '6eccdad8cb42bf528e096161672c94b6', kind: 'budget_low', severity: 'warn',
  subject_id: 'scope.dev', occurrence: 'auth-0001',
  summary: 'billing_scope scope.dev used 85% of limit', since_ms: 1_700_000_000_000,
  acked: false, ack: null,
};

export const RESPONSES = {
  'view.candidates.list': page([{ ...candidate, state: 'pending' }, { id: 'cand-2', state: 'revoked' }]),
  'view.candidates.pending': page([candidate]),
  'view.candidate.diff': {
    ...page([{ path: 'skill.content', change: 'modified', unified_diff: '-a\n+b\n', added_bytes: 2, removed_bytes: 2, truncated: false }]),
    candidate_id: 'cand-1', parent_digest: HEX, bundle_digest: HEX, edit_manifest_digest: HEX, truncated: false,
  },
  'view.releases.chain': page([release], {
    truncated: false, pointer: { active_release_id: 'rel-1', epoch: 1 }, uncertified: null,
  }),
  'view.reports.list': page([{
    report_id: 'rep-1', report_digest: HEX, record_kind: 'formal_report', report_kind: 'formal',
    verdict: 'pass', created_at_ms: 1, applicable_config: null, environment_unrecorded: true,
    model_unverified: false,
  }]),
  'view.skills.list': page([{
    skill_id: 'skill-1', digest: HEX, content_bytes: 3, content_prefix: 'abc', applicability_prefix: '',
  }]),
  'view.skills.search': page([{ skill_id: 'skill-1', digest: HEX, content_bytes: 12, content_prefix: 'content', applicability_prefix: 'when', score: 1 }]),
  'view.jobs.list': page([{ job_id: 'job-1', operation: 'optimization.step', actor: 'admin-1', state: 'queued', error_code: null, created_at: 1, finished_at: null }]),
  'view.budget.summary': page([], { routing_binding: null }),
  'view.memory.banks': page([], { as_of_seq: 0 }),
  'view.memory.records': page([], { as_of_seq: 0 }),
  'view.memory.recall': page([], { as_of_seq: 0 }),
  'view.findings.list': page([finding], { truncated_kinds: [] }),
};

export const HEALTH = {
  version: '2.0.0', git_sha: 'mock', schema_digests: {}, guarantee_tier: 'default_local_single_tenant',
  capability_level: 'L0', host_claims: 'none (reference_host_structural_only)', bank_epoch_id: null,
  enabled_capabilities: [], caller: null, credential_isolation: 'unknown', self_approval_prevented: false,
  credential_reachability: { status: 'not_measured' }, eval_arm_sha256: null, memory_banks: null,
  delivery_mismatch: null,
};

// `override(request, response)` may answer in place of the normal behaviour.
export async function startMockServe({ token, host = '127.0.0.1', port = 0 }) {
  const mock = { requests: [], override: null };
  const server = createServer((request, response) => {
    const chunks = [];
    request.on('data', (chunk) => chunks.push(chunk));
    request.on('end', () => {
      const seen = { method: request.method, url: request.url, headers: request.headers, body: Buffer.concat(chunks) };
      mock.requests.push(seen);
      if (mock.override) return mock.override(seen, response);
      const send = (status, value) => {
        response.writeHead(status, { 'content-type': 'application/json' });
        response.end(JSON.stringify(value));
      };
      if (request.headers.authorization !== `Bearer ${token}`) return send(401, { error: { code: 'invalid_bearer_token' } });
      if (request.method === 'GET' && request.url === '/v2/health') return send(200, HEALTH);
      const name = request.url.startsWith('/v1/manage/') ? request.url.slice('/v1/manage/'.length) : '';
      if (request.method === 'POST' && Object.hasOwn(RESPONSES, name)) return send(200, RESPONSES[name]);
      return send(403, { error: { code: 'forbidden' } });
    });
  });
  await new Promise((resolve) => server.listen(port, host, resolve));
  mock.port = server.address().port;
  mock.url = `http://${host === '::1' ? '[::1]' : host}:${mock.port}`;
  mock.close = () => new Promise((resolve) => { server.closeAllConnections(); server.close(resolve); });
  return mock;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const mock = await startMockServe({ token: process.argv[3], port: Number(process.argv[2]) });
  console.log(mock.url);
}
