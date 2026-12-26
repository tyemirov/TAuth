// @ts-check
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const { join } = require('node:path');

async function moduleFrom(name) {
  const source = await readFile(join(__dirname, '..', 'web/app', name), 'utf8');
  return import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
}
function deferred() {
  let resolve, reject;
  const promise = new Promise((yes, no) => { resolve = yes; reject = no; });
  return { promise, resolve, reject };
}
const resource = (overrides = {}) => ({ id: 'invite-1', email: 'reader@example.test', created_at: '2026-12-01T00:00:00Z', expires_at: '2026-12-03T00:00:00Z', delivery_status: 'queued', ...overrides });

async function harness(options = {}) {
  const { Invitations } = await moduleFrom('invitations.js');
  const renders = [], calls = [];
  let key = 0;
  const view = new Invitations({
    read: async (id, signal) => { calls.push({ method: 'GET', id, signal }); return { enabled: true, items: [], requirements: [] }; },
    create: async (id, email, key, signal) => { calls.push({ method: 'POST', id, email, key, signal }); return resource({ email }); },
    render: state => renders.push(structuredClone(state)),
    onUnauthorized: () => calls.push({ unauthorized: true }),
    newKey: () => 'key-' + ++key,
    now: () => Date.parse('2026-12-02T00:00:00Z'),
    ...options,
  });
  return { view, renders, calls };
}

test('invitation view loads on entry, creates only on submit, and preserves the current draft during synchronization', async () => {
  const { view, calls } = await harness();
  const owner = new AbortController();
  await view.select('tenant-a', owner.signal);
  assert.equal(calls.length, 0);
  await view.setVisible(true);
  assert.equal(calls[0].method, 'GET');
  view.setEmail('reader@example.test');
  await view.refresh();
  assert.equal(view.state.email, 'reader@example.test');
  await view.send();
  assert.deepEqual(calls.find(call => call.method === 'POST'), { method: 'POST', id: 'tenant-a', email: 'reader@example.test', key: 'key-1', signal: calls[0].signal });
  assert.equal(view.state.email, '');
  assert.equal(view.state.sending, false);
});

test('uncertain requests retry with the same key and recipient changes select a new key', async () => {
  const creates = [];
  const { view } = await harness({ create: async (id, email, key) => { creates.push({ id, email, key }); throw new Error('Network unavailable'); } });
  await view.select('tenant-a', new AbortController().signal);
  await view.setVisible(true);
  view.setEmail('reader@example.test');
  await view.send();
  await view.send();
  view.setEmail('another@example.test');
  await view.send();
  assert.deepEqual(creates.map(call => call.key), ['key-1', 'key-1', 'key-2']);
  assert.equal(view.state.email, 'another@example.test');
  assert.equal(view.state.error, 'Network unavailable');
});

test('editing an uncertain recipient away and back preserves its original retry key', async () => {
  const keys = [];
  const { view } = await harness({ create: async (_id, _email, key) => { keys.push(key); throw new Error('Uncertain outcome'); } });
  await view.select('tenant-a', new AbortController().signal);
  await view.setVisible(true);
  view.setEmail('reader@example.test');
  await view.send();
  view.setEmail('another@example.test');
  view.setEmail('reader@example.test');
  await view.send();
  assert.deepEqual(keys, ['key-1', 'key-1']);
});

test('tenant switching aborts in-flight reads and rejects responses from the previous owner scope', async () => {
  const oldRead = deferred();
  const { view, calls } = await harness({ read: async (id, signal) => {
    calls.push({ id, signal });
    return id === 'tenant-a' ? oldRead.promise : { enabled: true, items: [resource({ email: 'new-owner@example.test' })], requirements: [] };
  } });
  await view.select('tenant-a', new AbortController().signal);
  const loading = view.setVisible(true);
  view.setEmail('private-draft@example.test');
  await view.select('tenant-b', new AbortController().signal);
  assert.equal(calls[0].signal.aborted, true);
  assert.equal(view.state.email, '');
  oldRead.resolve({ enabled: true, items: [resource()], requirements: [] });
  await loading;
  assert.equal(view.state.items[0].email, 'new-owner@example.test');
  const owner = new AbortController();
  await view.select('tenant-b', owner.signal);
  owner.abort();
  assert.equal(view.state.items.length, 0);
  assert.equal(view.state.enabled, false);
});

test('late send completion cannot populate another tenant or erase its draft', async () => {
  const send = deferred();
  const { view, calls } = await harness({ create: async (id, email, key, signal) => { calls.push({ id, email, key, signal }); return send.promise; } });
  await view.select('tenant-a', new AbortController().signal);
  await view.setVisible(true);
  view.setEmail('first@example.test');
  const sending = view.send();
  await view.select('tenant-b', new AbortController().signal);
  view.setEmail('second@example.test');
  send.resolve(resource({ email: 'first@example.test' }));
  await sending;
  assert.equal(view.state.email, 'second@example.test');
  assert.equal(view.state.items.length, 0);
  assert.equal(view.state.message, '');
});

test('disabled tenants cannot send and authentication failure clears protected invitation state', async () => {
  const { view, calls } = await harness({ read: async () => ({ enabled: false, requirements: ['password_disabled', 'configuration_inactive'], items: [] }) });
  await view.select('tenant-a', new AbortController().signal);
  await view.setVisible(true);
  view.setEmail('reader@example.test');
  await view.send();
  assert.equal(calls.length, 0);
  assert.deepEqual(view.state.requirements, ['password_disabled', 'configuration_inactive']);
  const failed = await harness({ read: async () => { throw { status: 401, message: 'Sign in again' }; } });
  await failed.view.select('tenant-a', new AbortController().signal);
  await failed.view.setVisible(true);
  assert.equal(failed.view.state.enabled, false);
  assert.equal(failed.calls[0].unauthorized, true);
});

test('invitation resource validation keeps safe fields and derives accepted and expired states only', async () => {
  const { invitation, invitationList, invitationStatus } = await moduleFrom('client.js');
  assert.deepEqual(invitation({ ...resource(), token: 'secret', password: 'secret' }), resource());
  assert.deepEqual(invitationList({ enabled: true, items: [resource()], requirements: [] }), { enabled: true, items: [resource()], requirements: [] });
  // An active setup can coexist with saved changes that still need activation.
  assert.deepEqual(invitationList({ enabled: true, items: [], requirements: ['configuration_inactive'] }),
    { enabled: true, items: [], requirements: ['configuration_inactive'] });
  const every = ['password_disabled', 'email_delivery_required', 'invitation_url_required', 'configuration_inactive'];
  assert.deepEqual(invitationList({ enabled: false, requirements: every, items: [resource()] }), {
    enabled: false, requirements: every, items: [resource()],
  });
  assert.throws(() => invitationList({ enabled: false, requirements: ['unsupported_reason'], items: [] }));
  assert.throws(() => invitationList({ enabled: false, requirements: [], items: [] }));
  assert.throws(() => invitationList({ enabled: false, unavailable_reason: 'password_disabled', items: [] }));
  assert.throws(() => invitationList({ enabled: 'yes', items: [], requirements: [] }));
  assert.throws(() => invitation(resource({ delivery_status: 'made-up' })));
  assert.throws(() => invitation(resource({ expired: 'false' })));
  assert.throws(() => invitation(resource({ delivery_attempt_id: 17 })));
  assert.throws(() => invitation(resource({ expires_at: 'invalid' })));
  const now = Date.parse('2026-12-02T00:00:00Z');
  const released = resource({ expired: false, delivery_attempt_id: 'attempt-id' });
  assert.deepEqual(invitation(released), released);
  assert.equal(invitationStatus(invitation(resource({ expired: true })), now), 'expired');
  for (const delivery_status of ['registered', 'sending', 'queued', 'sent', 'failed', 'uncertain']) {
    assert.equal(invitationStatus(resource({ delivery_status }), now), delivery_status);
  }
  assert.equal(invitationStatus(resource({ expires_at: '2026-12-02T00:00:00Z' }), now), 'expired');
  assert.equal(invitationStatus(resource({ accepted_at: '2026-12-01T01:00:00Z', expires_at: '2026-12-01T02:00:00Z' }), now), 'accepted');
});


test('invitation client uses the scoped collection, session credentials, CSRF, and explicit idempotency key', async t => {
  const { Client } = await moduleFrom('client.js');
  const requests = [];
  t.mock.method(global, 'fetch', async (url, options) => {
    requests.push({ url, options });
    return { ok: true, json: async () => options.method === 'GET' ? { enabled: true, items: [resource()], requirements: [] } : resource(), headers: new Headers() };
  });
  const client = new Client('https://auth.example.test');
  const signal = new AbortController().signal;
  assert.equal((await client.invitations('tenant/encoded', signal)).items[0].email, 'reader@example.test');
  assert.equal((await client.invite('tenant/encoded', 'reader@example.test', 'retry-key', signal)).id, 'invite-1');
  assert.equal(requests[0].url, 'https://auth.example.test/api/management/tenants/tenant%2Fencoded/invitations');
  assert.equal(requests[1].options.credentials, 'include');
  assert.equal(requests[1].options.headers['X-TAuth-CSRF'], '1');
  assert.equal(requests[1].options.headers['Idempotency-Key'], 'retry-key');
  assert.equal(requests[1].options.signal, signal);
  assert.deepEqual(JSON.parse(requests[1].options.body), { email: 'reader@example.test' });
});


test('a fresh list confirming the newest recipient invitation expired retires its uncertain retry key', async () => {
  let items = [];
  const keys = [];
  const { view } = await harness({
    read: async () => ({ enabled: true, items, requirements: [] }),
    create: async (_id, _email, key) => { keys.push(key); throw new Error('Unknown delivery outcome'); },
  });
  await view.select('tenant-a', new AbortController().signal);
  await view.setVisible(true);
  view.setEmail('reader@example.test');
  await view.send();
  const expired = resource({ id: 'old-invitation', expires_at: '2026-12-01T23:59:59Z' });
  items = [resource({ id: 'current-invitation' }), expired];
  await view.refresh();
  await view.send();
  assert.deepEqual(keys, ['key-1', 'key-1']);
  items = [expired];
  await view.refresh();
  await view.send();
  assert.deepEqual(keys, ['key-1', 'key-1', 'key-2']);
});
