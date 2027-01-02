// @ts-check
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const { join } = require('node:path');

async function requirements() {
  const source = await readFile(join(__dirname, '..', 'web/app/requirements.js'), 'utf8');
  return import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
}

const stored = {
  google_web_client_id: 'app.apps.googleusercontent.com', frontend_origins: ['https://app.example.com'], api_base_url: 'https://api.example.com',
  local_development: false, session_ttl: '15m', refresh_ttl: '720h', google_sign_in: true, apple_sign_in: false, password_sign_in: false,
  password_policy: { minimum_length: 0, require_character_mix: false }, allowed_users: null,
};
const noFacts = { appleConfigured: false, appleNeedsOrigin: false, nativeGoogleConfigured: false, googleRedirectConfigured: false, invitationURL: '', resetURL: '' };

test('origins follow the rules that TAuth applies', async () => {
  const { cleanOrigin, originNeed } = await requirements();
  for (const [entered, clean] of [
    [' https://App.Example.com/ ', 'https://app.example.com'],
    ['https://app.example.com:443', 'https://app.example.com'],
    ['https://app.example.com/path', 'https://app.example.com/path'],
    ['https://user@app.example.com', 'https://user@app.example.com'],
    ['app.example.com', 'app.example.com'],
    ['', ''],
  ]) assert.equal(cleanOrigin(entered), clean, entered);
  for (const [origin, local] of /** @type {[string,boolean][]} */ ([
    ['https://app.example.com', false], ['https://app.example.com:8443', false], ['http://localhost:3000', true], ['http://127.0.0.1:3000', true],
    ['http://[::1]:3000', true], ['https://app.example.com', true],
  ])) assert.equal(originNeed(origin, local), '', origin);
  for (const [origin, local, need] of /** @type {[string,boolean,RegExp][]} */ ([
    ['app.example.com', false, /complete origin/], ['ftp://app.example.com', false, /HTTPS origin/], ['http://localhost:3000', false, /Turn on local development/],
    ['http://app.example.com', false, /HTTPS origin/], ['http://app.example.com', true, /HTTPS origin/], ['https://app', false, /public host name/],
    ['https://app.example.com.', false, /public host name/], ['https://192.0.2.1', false, /public host name/], ['https://app.example.com/v1', false, /without a path/],
  ])) assert.match(originNeed(origin, local), need, origin);
});

test('durations use the Go format', async () => {
  const { durationSeconds } = await requirements();
  for (const [value, seconds] of /** @type {[string,number][]} */ ([['15m', 900], ['1h30m', 5400], ['0.5h', 1800], ['720h0m0s', 2592000], ['1500ms', 1.5]]))
    assert.equal(durationSeconds(value), seconds, value);
  for (const value of ['', '15', 'm', '15 m', '-5m']) assert.ok(Number.isNaN(durationSeconds(value)), value);
});

test('Configuration names the field that an edit still needs', async () => {
  const { configurationNeed } = await requirements();
  /** @param {Record<string,unknown>} change @param {Record<string,unknown>} [facts] */
  const need = (change, facts, github = false) => configurationNeed({ ...stored, ...change }, stored, { ...noFacts, ...facts }, github);
  for (const [change, facts] of /** @type {[Record<string,unknown>,Record<string,unknown>?][]} */ ([
    [{}], [{ api_base_url: '' }], [{ api_base_url: 'https://next.example.com' }, { appleNeedsOrigin: true, googleRedirectConfigured: true }],
    // A deployment contribution owns the Return URL, and a new Google client drops the stored redirect.
    [{ api_base_url: '' }, { appleConfigured: true }], [{ api_base_url: '', google_web_client_id: 'next.apps.googleusercontent.com' }, { googleRedirectConfigured: true }],
    [{ frontend_origins: [] }], [{ session_ttl: '1h', refresh_ttl: '1h' }], [{ refresh_ttl: '2160h' }],
    [{ google_web_client_id: '', password_sign_in: true }], [{ google_web_client_id: '' }, { nativeGoogleConfigured: true }],
    [{ frontend_origins: ['https://app.example.com', 'https://two.example.com'] }, { invitationURL: 'https://app.example.com/join' }],
    [{ frontend_origins: ['https://app.example.com', 'https://two.example.com'] }, { resetURL: 'https://app.example.com/reset' }],
  ])) assert.equal(need(change, facts), null, JSON.stringify(change));
  for (const [field, change, facts] of /** @type {[string,Record<string,unknown>,Record<string,unknown>?][]} */ ([
    ['frontend-origins', { frontend_origins: ['https://app.example.com', 'two'] }],
    ['frontend-origins', { frontend_origins: Array.from({ length: 21 }, (_, index) => `https://app${index}.example.com`) }],
    ['frontend-origins', { frontend_origins: ['https://two.example.com'] }, { invitationURL: 'https://app.example.com/join' }],
    ['frontend-origins', { frontend_origins: ['https://two.example.com'] }, { resetURL: 'https://app.example.com/reset' }],
    ['api-base', { api_base_url: 'https://api.example.com/v1' }],
    ['api-base', { local_development: true, api_base_url: 'http://localhost:8080' }],
    ['api-base', { api_base_url: '' }, { appleNeedsOrigin: true }],
    ['api-base', { api_base_url: '' }, { googleRedirectConfigured: true }],
    ['google-client', { google_web_client_id: '' }],
    ['password-minimum-length', { password_policy: { minimum_length: NaN, require_character_mix: false } }],
    ['password-minimum-length', { password_policy: { minimum_length: 1025, require_character_mix: false } }],
    ['allowed-users', { allowed_users: [] }], ['allowed-users', { allowed_users: ['owner@example.com', 'owner'] }],
    ['session-ttl', { session_ttl: '61m' }], ['session-ttl', { session_ttl: '' }],
    ['refresh-ttl', { refresh_ttl: '10m' }], ['refresh-ttl', { refresh_ttl: '2161h' }], ['refresh-ttl', { refresh_ttl: '' }],
  ])) assert.equal(need(change, facts)?.field, field, JSON.stringify(change));
  assert.equal(need({ google_web_client_id: '' }, {}, true), null);
  // An origin that TAuth already accepted does not block an unrelated edit.
  const provisioned = { ...stored, frontend_origins: ['http://legacy'], api_base_url: 'https://legacy-api' };
  assert.equal(configurationNeed({ ...provisioned, session_ttl: '20m' }, provisioned, noFacts, false), null);
});

test('the allowed users list never locks everyone out by accident', async () => {
  const { allowedUsersNeed, allowedUsersSummary } = await requirements();
  for (const [emails, saved] of /** @type {[string[]|null,string[]|null][]} */ ([
    [null, null], [null, ['owner@example.com']], [['owner@example.com', 'first.last+tag@mail.example.com'], null],
    // A deployment can store an empty list or an address without a public domain.
    [[], []], [['owner@intranet', 'owner@example.com'], ['owner@intranet']],
  ])) assert.equal(allowedUsersNeed(emails, saved), '', JSON.stringify(emails));
  for (const saved of [null, ['owner@example.com']]) assert.match(allowedUsersNeed([], saved), /at least one email/);
  for (const email of ['owner', 'owner@', '@example.com', 'owner@example', 'a@example.com, b@example.com', 'Owner <owner@example.com>'])
    assert.match(allowedUsersNeed([email], null), /one complete email address per line/, email);
  assert.equal(allowedUsersSummary(null), 'All emails can sign in.');
  assert.equal(allowedUsersSummary([]), 'No one can sign in.');
  assert.equal(allowedUsersSummary(['owner@example.com']), 'Only 1 listed email can sign in.');
  assert.equal(allowedUsersSummary(['a@example.com', 'b@example.com']), 'Only 2 listed emails can sign in.');
});

test('a sign-in switch that cannot change explains why', async () => {
  const { switchNeeds } = await requirements();
  const available = { google: true, apple: true, github: false };
  assert.deepEqual(switchNeeds({ ...stored, password_sign_in: true }, available, ''), { google: '', apple: '', password: '' });
  assert.match(switchNeeds(stored, available, '').google, /Keep one sign-in method on/);
  assert.equal(switchNeeds(stored, { ...available, github: true }, '').google, '');
  const missing = switchNeeds({ ...stored, google_sign_in: false, password_sign_in: true }, { google: false, apple: false, github: false }, 'Add the Apple credentials first.');
  assert.equal(missing.google, 'Enter the Google web client ID first.');
  assert.equal(missing.apple, 'Add the Apple credentials first.');
  assert.match(missing.password, /Keep one sign-in method on/);
});

test('local development stays on while an origin needs it', async () => {
  const { localDevelopmentNeed } = await requirements();
  const local = { ...stored, local_development: true };
  assert.equal(localDevelopmentNeed(local), '');
  assert.match(localDevelopmentNeed({ ...local, api_base_url: 'https://localhost:8080' }), /Replace the localhost origins/);
  assert.equal(localDevelopmentNeed({ ...stored, api_base_url: 'https://localhost:8080' }), '');
});

test('dialogs and invitations name the next missing value', async () => {
  const { nameNeed, recipientNeed, tenantNeed } = await requirements();
  assert.equal(nameNeed('App'), '');
  assert.equal(nameNeed(''), 'Enter a name.');
  assert.equal(nameNeed('я'.repeat(61)), 'Enter a shorter name.');
  const entry = { name: 'App', environment: '', origin: 'http://localhost:3000', googleClientID: 'app-1.apps.googleusercontent.com' };
  assert.equal(tenantNeed(entry), null);
  for (const [field, change] of /** @type {[string,Record<string,string>][]} */ ([
    ['new-name', { name: '' }], ['new-environment', { environment: 'я'.repeat(21) }], ['new-origin', { origin: '' }], ['new-origin', { origin: 'https://app' }],
    ['new-google-client', { googleClientID: 'app-1' }],
  ])) assert.equal(tenantNeed({ ...entry, ...change })?.field, field);
  const now = Date.parse('2026-12-02T00:00:00Z');
  /** @param {Record<string,unknown>} change */
  const invitation = (change) => [{ id: 'one', email: 'reader@example.com', created_at: '2026-12-01T00:00:00Z', expires_at: '2026-12-03T00:00:00Z', delivery_status: 'sent', ...change }];
  assert.match(recipientNeed('', false, [], now), /Enter the recipient/);
  assert.match(recipientNeed('reader@', false, [], now), /complete email address/);
  assert.match(recipientNeed(' Reader@example.com', true, invitation({}), now), /already has an invitation/);
  assert.match(recipientNeed('reader@example.com', true, invitation({ delivery_status: 'registered' }), now), /already has an invitation/);
  assert.equal(recipientNeed('reader@example.com', true, invitation({ expired: true }), now), '');
  for (const change of [{ expires_at: '2026-12-01T12:00:00Z' }, { accepted_at: '2026-12-01T12:00:00Z' }, { delivery_status: 'failed' }, { email: 'other@example.com' }])
    assert.equal(recipientNeed('reader@example.com', true, invitation(change), now), '', JSON.stringify(change));
  assert.match(recipientNeed('reader@example.com', true, invitation({ delivery_status: 'failed', notification_id: 'n1' }), now), /already has an invitation/);
  assert.match(recipientNeed('reader@example.com', true, invitation({ delivery_status: 'failed', delivery_attempt_id: 'attempt-1' }), now), /already has an invitation/);
});
