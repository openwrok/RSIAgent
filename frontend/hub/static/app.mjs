// Hub pages (plan2:H1-08, plan2:H1-11, plan2:H3-05). Everything from the
// server is written with textContent. Nothing is stored, logged or put into
// the address.

// The views wired in the first Hub phase, with their request fields.
export const H1_PAGES = Object.freeze([
  { view: 'view.candidates.pending', title: 'Pending candidates', fields: [] },
  { view: 'view.candidates.list', title: 'Candidates', fields: ['state'] },
  { view: 'view.candidate.diff', title: 'Candidate diff', fields: ['candidate_id'], required: ['candidate_id'], unfixed: true },
  { view: 'view.releases.chain', title: 'Release chain', fields: ['profile_id'], required: ['profile_id'] },
  { view: 'view.reports.list', title: 'Reports', fields: ['kind'] },
  { view: 'view.skills.list', title: 'Skills', fields: ['profile_id'], required: ['profile_id'] },
  { view: 'view.skills.search', title: 'Skill search', fields: ['profile_id', 'query'], required: ['profile_id', 'query'], unfixed: true },
  { view: 'view.jobs.list', title: 'Jobs', fields: ['state', 'operation'], unfixed: true },
  { view: 'view.budget.summary', title: 'Budgets', fields: ['billing_scope'] },
]);

export const PAGES = Object.freeze([
  ...H1_PAGES,
  {
    view: 'view.findings.list',
    title: 'Findings',
    fields: ['severity', 'kind', 'include_acked'],
    booleans: ['include_acked'],
  },
]);

const NON_ACKABLE_KINDS = new Set(['dev_channel_active', 'policy_unverified_benefit']);
const ACK_NOTE_MAX_BYTES = 512;
const utf8Length = (value) => new TextEncoder().encode(value).length;

const UNFIXED_NOTE = 'Some field names of this view are not fixed yet; fields are shown as the server names them.';

// Characters that a page or a terminal does not show as they are.
const UNSEEN = /[\u007f-\u009f\u061c\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]/g;

const filled = (value) => typeof value === 'string' && value !== '';

const certification = (value) => {
  if (value === false) return 'certified';
  if (value === true) return 'NOT certified';
  if (value === null) return 'not applicable (this pointer has no host class)';
  return 'unknown';
};

export function start({ document, fetch }) {
  const byId = (id) => document.getElementById(id);
  const element = (tag, text) => {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    return node;
  };
  const button = (label, onClick) => {
    const node = element('button', label);
    node.type = 'button';
    node.addEventListener('click', onClick);
    return node;
  };
  // Each new listing drops what earlier requests are still going to return.
  let generation = 0;
  let commandGeneration = 0;

  const status = (text, failed = false) => {
    byId('status').textContent = text;
    byId('status').className = failed ? 'error' : '';
  };

  async function post(path, payload) {
    const response = await fetch(path, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(payload),
    });
    let data = null;
    try {
      data = await response.json();
    } catch {
      // Some refusals have no body.
    }
    if (!response.ok || data === null) {
      const code = data?.error?.code;
      throw new Error(typeof code === 'string' ? `${response.status} ${code}` : `${response.status}`);
    }
    return data;
  }

  const clearCommand = () => {
    commandGeneration += 1;
    byId('command').replaceChildren();
  };

  // Renders one operation's command; `context` says what it was built from.
  async function showCommand(build) {
    clearCommand();
    const mine = commandGeneration;
    const panel = byId('command');
    try {
      const { operation, payload, context } = await build();
      const rendered = await post('/api/commands/render', { operation, payload });
      if (mine !== commandGeneration) return;
      const unseen = [...new Set(rendered.command.match(UNSEEN))]
        .map((c) => `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`);
      const nodes = [element('h3', operation)];
      if (context) nodes.push(element('p', context));
      nodes.push(element('pre', rendered.command), element('p', `request_sha256: ${rendered.request_sha256}`));
      const historyNote = operation === 'findings.ack'
        ? 'The here-document body is kept in your shell history; for findings.ack, note is stored as a digest in RSIA but appears in clear in your shell history.'
        : 'The here-document body is kept in your shell history.';
      nodes.push(element('p', historyNote));
      if (unseen.length) {
        const warning = element('p', `This command holds characters that are not shown: ${unseen.join(', ')}`);
        warning.className = 'warning';
        nodes.push(warning);
      }
      panel.replaceChildren(...nodes);
      if (typeof panel.focus === 'function') panel.focus();
    } catch (error) {
      if (mine === commandGeneration) {
        panel.replaceChildren(element('p', `No command: ${error.message}`));
        if (typeof panel.focus === 'function') panel.focus();
      }
    }
  }

  // The approver states which release the approval would supersede, so the
  // pointer is read when the button is pressed and shown with the command.
  const approve = (item) => showCommand(async () => {
    const chain = await post('/api/view/view.releases.chain', { profile_id: item.profile_id });
    const { active_release_id: active, epoch } = chain.pointer ?? {};
    if (!(active === null || filled(active)) || !Number.isSafeInteger(epoch)) throw new Error('the release pointer could not be read');
    return {
      operation: 'release.approve',
      payload: {
        candidate_id: item.candidate_id,
        report_id: item.report_id,
        expected_bundle_digest: item.bundle_digest,
        expected_edit_manifest_digest: item.edit_manifest_digest,
        expected_report_digest: item.report_digest,
        expected_active_release_id: active,
        expected_pointer_epoch: epoch,
      },
      context: `Candidate ${item.candidate_id} on ${item.profile_id}. `
        + (active === null ? 'There is no active release' : `Supersedes release ${active}`)
        + ` (pointer epoch ${epoch}).`,
    };
  });

  // Why a superseded release cannot be rolled back to from this read, if it
  // cannot. Nothing is filled in by guess.
  function rollbackRefusal(item, pointer) {
    if (!filled(item.environment_digest)) return 'the environment_digest is not in the view';
    if (!filled(item.profile_id)) return 'the profile_id is not in the view';
    if (pointer?.active_release_id === null) return 'there is no active release';
    if (!filled(pointer?.active_release_id) || !Number.isSafeInteger(pointer.epoch)) return 'the release pointer could not be read';
    return pointer.active_release_id === item.id ? 'it is already the active release' : null;
  }

  // Target, digest and pointer epoch all come from the listing on screen.
  function rollback(item, pointer) {
    const reason = rollbackRefusal(item, pointer);
    if (reason) return element('p', `No rollback command: ${reason}.`);
    return button('Show rollback command', () => showCommand(async () => ({
      operation: 'release.rollback',
      payload: {
        profile_id: item.profile_id,
        target_release_id: item.id,
        expected_pointer_epoch: pointer.epoch,
        environment_digest: item.environment_digest,
      },
      context: `Rolls ${item.profile_id} back from ${pointer.active_release_id} to target release ${item.id} `
        + `(pointer epoch ${pointer.epoch}, environment ${item.environment_digest}).`,
    })));
  }

  function acknowledge(item) {
    if (item.acked === true) return [element('p', 'Already acknowledged.')];
    if (NON_ACKABLE_KINDS.has(item.kind)) return [element('p', 'Cannot be acknowledged: this kind is always listed.')];
    if (!filled(item.finding_key)) return [element('p', 'No acknowledgement command: finding_key is missing.')];
    const noteInput = element('input');
    noteInput.name = 'note';
    noteInput.value = '';
    const label = element('label', 'note (optional, <= 512 bytes)');
    label.append(noteInput);
    const show = button('Show acknowledge command', () => showCommand(async () => {
      const note = noteInput.value;
      if (utf8Length(note) > ACK_NOTE_MAX_BYTES) {
        throw new Error(`note exceeds ${ACK_NOTE_MAX_BYTES} bytes`);
      }
      const payload = {
        request_key: `fack-${item.finding_key}`,
        finding_key: item.finding_key,
      };
      if (note !== '') payload.note = note;
      return {
        operation: 'findings.ack',
        payload,
        context: `Acknowledge finding ${item.finding_key} (${item.kind ?? 'unknown'}).`,
      };
    }));
    return [label, show];
  }

  function actions(view, item, data) {
    if (view === 'view.findings.list') return acknowledge(item);
    if (view === 'view.candidates.pending') {
      const complete = ['candidate_id', 'report_id', 'bundle_digest', 'edit_manifest_digest', 'report_digest', 'profile_id']
        .every((key) => filled(item[key]));
      return complete ? [button('Show approval command', () => approve(item))] : [element('p', 'No formal report yet: nothing to approve.')];
    }
    if (view !== 'view.releases.chain' || !filled(item.id)) return [];
    const show = (operation, payload) => () => showCommand(async () => ({ operation, payload }));
    if (item.state === 'approved') return [button('Show canary command', show('release.canary', { release_id: item.id }))];
    if (item.state === 'superseded') return [rollback(item, data.pointer)];
    const epoch = data.pointer?.epoch;
    if (item.state === 'canary' && Number.isSafeInteger(epoch)) {
      return [button('Show activation command', show('release.activate', { release_id: item.id, expected_pointer_epoch: epoch }))];
    }
    return [];
  }

  const list = (entries) => {
    const node = element('dl');
    for (const [key, value] of entries) {
      node.append(element('dt', key), element('dd', typeof value === 'string' ? value : JSON.stringify(value, null, 1)));
    }
    return node;
  };

  function itemNode(view, item, data) {
    const node = element('article');
    // A withdrawn or unreadable entry shows its id and state, whatever else came.
    if (item?.state === 'revoked' || item?.state === 'unreadable') {
      node.append(list([['id', item.id ?? null], ['state', item.state]]));
      return node;
    }
    node.append(list(Object.entries(item ?? {})), ...actions(view, item ?? {}, data));
    return node;
  }

  function summary(view, data) {
    const entries = [];
    if (view === 'view.releases.chain') {
      entries.push(['active release', data.pointer?.active_release_id ?? 'none'], ['pointer epoch', data.pointer?.epoch ?? 'unknown']);
      entries.push(['certification', certification(data.uncertified)]);
      if (data.memory_policy_enablement !== undefined) entries.push(['memory policy', data.memory_policy_enablement]);
    }
    if (view === 'view.budget.summary') entries.push(['routing binding', data.routing_binding ?? 'none']);
    if (view === 'view.findings.list' && Array.isArray(data.truncated_kinds) && data.truncated_kinds.length) {
      entries.push(['truncated kinds', data.truncated_kinds.join(', ')]);
    }
    if (data.truncated === true) entries.push(['truncated', 'yes: not everything is listed']);
    return entries.length ? [list(entries)] : [];
  }

  async function load(page, payload) {
    generation += 1;
    const mine = generation;
    clearCommand();
    byId('summary').replaceChildren();
    byId('items').replaceChildren();
    byId('pager').replaceChildren();
    status('Loading…');
    let data;
    try {
      data = await post(`/api/view/${page.view}`, payload);
      if (!Array.isArray(data.items)) throw new Error('unexpected answer');
      if (page.view === 'view.findings.list') {
        const validKinds = Array.isArray(data.truncated_kinds)
          && data.truncated_kinds.every((kind) => typeof kind === 'string');
        const validCursor = data.next_cursor === null || filled(data.next_cursor);
        if (!validKinds || !validCursor) throw new Error('unexpected answer');
      }
    } catch (error) {
      if (mine === generation) status(`Request failed: ${error.message}`, true);
      return;
    }
    if (mine !== generation) return;
    byId('summary').replaceChildren(...summary(page.view, data));
    byId('items').replaceChildren(...data.items.map((item) => itemNode(page.view, item, data)));
    if (filled(data.next_cursor)) {
      byId('pager').replaceChildren(button('Next page', () => load(page, { ...payload, cursor: data.next_cursor })));
    }
    if (page.view === 'view.findings.list') {
      const hasTruncated = data.truncated_kinds.length > 0;
      const hasMore = filled(data.next_cursor);
      if (hasTruncated || hasMore) {
        const reasons = [];
        if (hasTruncated) reasons.push('some kinds are truncated');
        if (hasMore) reasons.push('more pages available');
        status(`${data.items.length} shown (incomplete: ${reasons.join('; ')})`);
      } else {
        status(data.items.length ? `${data.items.length} shown` : 'Nothing to show');
      }
    } else {
      status(data.items.length ? `${data.items.length} shown` : 'Nothing to show');
    }
  }

  function open(page) {
    generation += 1;
    clearCommand();
    for (const tab of byId('views').children) {
      if (tab.textContent === page.title) tab.setAttribute('aria-current', 'page');
      else tab.removeAttribute('aria-current');
    }
    byId('title').textContent = page.title;
    byId('note').textContent = page.unfixed ? UNFIXED_NOTE : '';
    for (const id of ['summary', 'items', 'pager']) byId(id).replaceChildren();
    status('');

    const inputs = page.fields.map((name) => {
      const input = element('input');
      input.name = name;
      input.value = '';
      return input;
    });
    const submit = element('button', 'Load');
    submit.type = 'submit';
    byId('filters').replaceChildren(...inputs.map((input) => {
      const label = element('label', input.name);
      label.append(input);
      return label;
    }), ...(inputs.length ? [submit] : []));
    // The form is never submitted by the browser: it has no address to go to.
    byId('filters').onsubmit = (event) => {
      event.preventDefault();
      const payload = {};
      const booleans = new Set(page.booleans ?? []);
      for (const input of inputs) {
        if (input.value === '') continue;
        if (booleans.has(input.name)) {
          if (input.value === 'true') payload[input.name] = true;
          else if (input.value === 'false') payload[input.name] = false;
          else return status(`Invalid ${input.name}: use true or false`, true);
        } else {
          payload[input.name] = input.value;
        }
      }
      const missing = (page.required ?? []).filter((name) => !(name in payload));
      if (missing.length) return status(`Fill in: ${missing.join(', ')}`, true);
      return load(page, payload);
    };
    return page.required ? undefined : load(page, {});
  }

  byId('views').replaceChildren(...PAGES.map((page) => button(page.title, () => open(page))));
}

if (typeof document !== 'undefined') start({ document, fetch: (...args) => fetch(...args) });
