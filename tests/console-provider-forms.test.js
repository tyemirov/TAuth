// @ts-check
const test = require('node:test');
const assert = require('node:assert/strict');
const { readFile } = require('node:fs/promises');
const { join } = require('node:path');

async function moduleFrom(name) {
  const source = await readFile(join(__dirname, '..', 'web/app', name), 'utf8');
  return import('data:text/javascript;base64,' + Buffer.from(source).toString('base64'));
}

const origins = ['https://app.example.test'];
const resetURL = 'https://app.example.test/password/reset';
const unconfiguredDelivery = { invitationURL: '', keyConfigured: false, keySetupURL: '', resetURL: '', recoveryEnabled: false, accountManagementEnabled: false, passwordEnabled: true };
const configuredDelivery = { ...unconfiguredDelivery, invitationURL: 'https://app.example.test/invite', keyConfigured: true, keySetupURL: 'https://pingwin.example.test/' };
const deliveryValues = (overrides = {}) => ({ invitationURL: 'https://app.example.test/invite', apiKey: '', resetURL: '', recoveryEnabled: false, ...overrides });
const returnURL = 'https://api.example.test/auth/apple/callback';
const unconfiguredApple = { configured: false, clientID: '', nativeClientIDs: [], androidRedirectURIs: [], teamID: '', keyID: '', redirectURI: returnURL, keyConfigured: false };
const configuredApple = { configured: true, clientID: 'com.example.web', nativeClientIDs: ['com.example.ios'], androidRedirectURIs: ['com.example.app:/apple'], teamID: 'TEAM123456', keyID: 'KEY1234567', redirectURI: returnURL, keyConfigured: true };
const key = '-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg\n-----END PRIVATE KEY-----\n';
const appleValues = (overrides = {}) => ({
  clientID: 'com.example.web', nativeClientIDs: 'com.example.ios', androidRedirectURIs: 'com.example.app:/apple', teamID: 'TEAM123456', keyID: 'KEY1234567',
  privateKey: '', ...overrides,
});
const noNulls = (value) => !JSON.stringify(value).includes('null');

test('first delivery setup needs the setup page and a Pingwin key', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(deliveryPatch(unconfiguredDelivery, deliveryValues({ invitationURL: '' }), origins, false).problem,
    { field: 'delivery-invitation-url', message: 'Enter the invitation setup URL to save delivery settings.', missing: true });
  assert.deepEqual(deliveryPatch(unconfiguredDelivery, deliveryValues(), origins, false).problem,
    { field: 'delivery-api-key', message: 'Enter the Pingwin API key to save delivery settings.', missing: true });
  const result = deliveryPatch(unconfiguredDelivery, deliveryValues({ apiKey: ' secret-key ' }), origins, false);
  assert.equal(result.problem, null);
  assert.deepEqual(result.body, { email_delivery: { password_invitation_url: 'https://app.example.test/invite', api_key: 'secret-key' } });
  assert.ok(noNulls(result.body));
});

test('delivery changes send only changed fields and keep the saved key', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues(), origins, false), { body: null, problem: null });
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'https://app.example.test/join' }), origins, false).body,
    { email_delivery: { password_invitation_url: 'https://app.example.test/join' } });
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ apiKey: 'next' }), origins, false).body,
    { email_delivery: { api_key: 'next' } });
  const body = JSON.stringify(deliveryPatch(unconfiguredDelivery, deliveryValues({ apiKey: 'first' }), origins, false).body);
  for (const field of ['server_address', 'connection_timeout_seconds', 'operation_timeout_seconds']) assert.ok(!body.includes(field), field);
});

test('delivery rejects pages off the tenant origins', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  for (const invitationURL of ['https://elsewhere.example.test/invite', 'http://app.example.test/invite', 'https://app.example.test/invite#form', 'not a url']) {
    const result = deliveryPatch(configuredDelivery, deliveryValues({ invitationURL }), origins, false);
    assert.equal(result.problem.field, 'delivery-invitation-url', invitationURL);
    assert.equal(result.problem.missing, false);
  }
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'http://localhost:3000/invite' }), ['http://localhost:3000'], true).problem, null);
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'http://localhost:3000/invite' }), ['http://localhost:3000'], false).problem.field, 'delivery-invitation-url');
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'http://app.example.test/invite' }), ['http://app.example.test'], true).problem.field, 'delivery-invitation-url');
});

test('provider settings require the recovery state and reset URL from TAuth', async () => {
  const { providerSettings } = await moduleFrom('client.js');
  const response = {
    revision: 4, google_web: { client_secret_configured: false }, google_native_clients: [],
    apple: { enabled: false, key_configured: false, client_id: '', native_client_ids: [], android_redirect_uris: [], team_id: '', key_id: '', redirect_uri: '' },
    password: { enabled: true, account_management_enabled: false, recovery_enabled: true },
    email_delivery: { key_configured: true, password_reset_url: resetURL },
  };
  assert.deepEqual(providerSettings(response).delivery, {
    recoveryEnabled: true, accountManagementEnabled: false, resetURL, invitationURL: '', keyConfigured: true, keySetupURL: '',
  });
  for (const password of [{ ...response.password, recovery_enabled: 'false' }, { ...response.password, account_management_enabled: undefined }])
    assert.throws(() => providerSettings({ ...response, password }), /Invalid provider settings/);
  assert.throws(() => providerSettings({ ...response, email_delivery: { key_configured: true } }), /Invalid service text/);
});

test('password recovery needs a trusted reset page, password sign-in and a mail key', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  const values = (page) => deliveryValues({ resetURL: page, recoveryEnabled: true });
  assert.equal(deliveryPatch(configuredDelivery, values(' '), origins, false).problem.field, 'delivery-reset-url');
  for (const page of ['not a url', 'https://app.example.test:8443/reset', 'https://other.example.test/reset', 'https://app.example.test/reset#', 'https://app.example.test/reset#form', 'https://someone@app.example.test/reset', 'https://@app.example.test/reset']) {
    const result = deliveryPatch(configuredDelivery, values(page), origins, false);
    assert.equal(result.body, null, page);
    assert.equal(result.problem.field, 'delivery-reset-url', page);
    assert.equal(result.problem.missing, false, page);
  }
  const local = { ...unconfiguredDelivery, keyConfigured: true };
  const localValues = (page) => ({ ...values(page), invitationURL: '' });
  assert.equal(deliveryPatch(local, localValues('http://localhost:3000/reset'), ['http://localhost:3000'], true).problem, null);
  assert.equal(deliveryPatch(local, localValues('http://localhost:3000/reset'), ['http://localhost:3000'], false).problem.field, 'delivery-reset-url');
  assert.equal(deliveryPatch(local, localValues('http://app.example.test/reset'), ['http://app.example.test'], true).problem.field, 'delivery-reset-url');
  assert.equal(deliveryPatch(unconfiguredDelivery, values(resetURL), origins, false).problem.field, 'delivery-api-key');
  assert.equal(deliveryPatch({ ...configuredDelivery, passwordEnabled: false }, values(resetURL), origins, false).problem.field, 'delivery-recovery-enabled');
});

test('password recovery saves independently of invitations and full account management', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  const enabled = deliveryValues({ resetURL, recoveryEnabled: true });
  const recovery = { password: { recovery_enabled: true }, email_delivery: { password_reset_url: resetURL } };
  assert.deepEqual(deliveryPatch(configuredDelivery, enabled, origins, false), { body: recovery, problem: null });
  const recoveryOnly = { ...enabled, invitationURL: '', apiKey: ' key ' };
  assert.deepEqual(deliveryPatch(unconfiguredDelivery, recoveryOnly, origins, false).body,
    { password: recovery.password, email_delivery: { password_reset_url: resetURL, api_key: 'key' } });
  const saved = { ...configuredDelivery, resetURL, recoveryEnabled: true };
  assert.deepEqual(deliveryPatch(saved, enabled, origins, false), { body: null, problem: null });
  assert.deepEqual(deliveryPatch({ ...saved, recoveryEnabled: false }, deliveryValues({ resetURL: '' }), origins, false).body,
    { email_delivery: { password_reset_url: '' } });
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ resetURL }), origins, false).body,
    { email_delivery: { password_reset_url: resetURL } });
  assert.deepEqual(deliveryPatch(saved, { ...enabled, invitationURL: 'https://app.example.test/join' }, origins, false).body,
    { email_delivery: { password_invitation_url: 'https://app.example.test/join' } });
  assert.deepEqual(deliveryPatch({ ...saved, invitationURL: '', passwordEnabled: false },
    deliveryValues({ invitationURL: '', resetURL }), origins, false).body, { password: { recovery_enabled: false } });
  assert.deepEqual(deliveryPatch({ ...saved, recoveryEnabled: false }, enabled, origins, false).body,
    { password: { recovery_enabled: true } });
  const full = { ...configuredDelivery, accountManagementEnabled: true, resetURL };
  assert.deepEqual(deliveryPatch(full, enabled, origins, false), { body: null, problem: null });
  assert.deepEqual(deliveryPatch(full, { ...enabled, recoveryEnabled: false }, origins, false), { body: null, problem: null });
  assert.deepEqual(deliveryPatch(full, { ...enabled, apiKey: 'next' }, origins, false).body, { email_delivery: { api_key: 'next' } });
});

test('the first Apple save enables Apple and sends every credential', async () => {
  const { applePatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(applePatch(unconfiguredApple, appleValues()).problem,
    { field: 'apple-private-key', message: 'Choose the .p8 private key file to save Apple credentials.', missing: true });
  assert.equal(applePatch(unconfiguredApple, appleValues({ teamID: ' ' , privateKey: key })).problem.field, 'apple-team-id');
  assert.deepEqual(applePatch(unconfiguredApple, appleValues({ keyID: '', privateKey: key })).problem,
    { field: 'apple-key-id', message: 'Enter the Key ID that Apple shows for this private key.', missing: true });
  assert.equal(applePatch(unconfiguredApple, appleValues({ keyID: 'KEY 123', privateKey: key })).problem.field, 'apple-key-id');
  const result = applePatch(unconfiguredApple, appleValues({ nativeClientIDs: 'com.example.ios\n\ncom.example.mac\n', privateKey: key }));
  assert.equal(result.problem, null);
  assert.deepEqual(result.body, { apple: {
    enabled: true, client_id: 'com.example.web', native_client_ids: ['com.example.ios', 'com.example.mac'], android_redirect_uris: ['com.example.app:/apple'],
    team_id: 'TEAM123456', key_id: 'KEY1234567', private_key: key,
  } });
  assert.deepEqual(applePatch(unconfiguredApple, appleValues({ nativeClientIDs: '', privateKey: key })).body.apple.native_client_ids, []);
});

test('Apple changes send only changed fields and a replacement key', async () => {
  const { applePatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(applePatch(configuredApple, appleValues()), { body: null, problem: null });
  assert.deepEqual(applePatch(configuredApple, appleValues({ teamID: 'NEXTTEAM01' })).body, { apple: { team_id: 'NEXTTEAM01' } });
  assert.deepEqual(applePatch(configuredApple, appleValues({ privateKey: key, keyID: 'NEXTKEY123' })).body, { apple: { key_id: 'NEXTKEY123', private_key: key } });
  assert.deepEqual(applePatch(configuredApple, appleValues({ nativeClientIDs: '' })).body, { apple: { native_client_ids: [] } });
  assert.equal(applePatch(configuredApple, appleValues({ nativeClientIDs: 'com.example.ios\ncom.example.ios' })).problem.field, 'apple-native-clients');
  assert.deepEqual(applePatch(configuredApple, appleValues({ androidRedirectURIs: 'com.example.app:/apple\n\n com.example.next://sign-in/apple ' })).body,
    { apple: { android_redirect_uris: ['com.example.app:/apple', 'com.example.next://sign-in/apple'] } });
  assert.deepEqual(applePatch(configuredApple, appleValues({ androidRedirectURIs: '' })).body, { apple: { android_redirect_uris: [] } });
  // TAuth's configuration tests read the same addresses.
  const fixture = (await readFile(join(__dirname, 'fixtures/android-redirect-uris.txt'), 'utf8')).split('\n');
  /** @param {string} verdict */
  const addresses = (verdict) => fixture.filter((line) => line.startsWith(verdict + ' ')).map((line) => line.slice(verdict.length + 1));
  assert.ok(addresses('accepted').length && addresses('rejected').length);
  const withoutAndroid = { ...configuredApple, androidRedirectURIs: [] };
  for (const address of addresses('accepted'))
    assert.deepEqual(applePatch(withoutAndroid, appleValues({ androidRedirectURIs: address })).body, { apple: { android_redirect_uris: [address] } }, address);
  for (const address of [...addresses('rejected'), 'com.example.app:/apple\ncom.example.app:/apple']) {
    const { body, problem } = applePatch(withoutAndroid, appleValues({ androidRedirectURIs: address }));
    assert.equal(body, null, address);
    assert.equal(problem.field, 'apple-android-redirects', address);
  }
  // An address that TAuth already stores cannot block another Apple change.
  const storedAddress = 'com.example.app://[::1]/apple';
  assert.deepEqual(applePatch({ ...configuredApple, androidRedirectURIs: [storedAddress] }, appleValues({ androidRedirectURIs: storedAddress, privateKey: key })).body, { apple: { private_key: key } });
  // TAuth derives the Return URL, so no Apple change sends it.
  assert.ok(!JSON.stringify(applePatch(configuredApple, appleValues({ clientID: 'com.example.next', privateKey: key })).body).includes('redirect_uri'));
});

test('key files must look like a small private key file', async () => {
  const { KEY_FILE_LIMIT, readKeyFile, keyIDFromFileName } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(readKeyFile(key, key.length), { key: key.trim(), problem: '' });
  assert.deepEqual(readKeyFile('\uFEFF  ' + key, key.length + 3), { key: key.trim(), problem: '' });
  for (const [contents, size] of [[key, KEY_FILE_LIMIT + 1], [key.replaceAll('PRIVATE KEY', 'EC PRIVATE KEY'), key.length], ['not a key', 9]]) {
    const result = readKeyFile(contents, size);
    assert.equal(result.key, '');
    assert.notEqual(result.problem, '');
  }
  assert.equal(keyIDFromFileName('AuthKey_KEY1234567.p8'), 'KEY1234567');
  assert.equal(keyIDFromFileName('key.p8'), '');
});

test('console writes run one at a time, even after a failure', async () => {
  const { serializeWrite, writesSettled } = await moduleFrom('write-queue.js');
  const events = [];
  let release;
  const first = serializeWrite(() => new Promise((resolve, reject) => { release = () => reject(new Error('stale')); events.push('first'); }));
  const second = serializeWrite(async () => { events.push('second'); return 2; });
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.deepEqual(events, ['first']);
  release();
  await assert.rejects(first, /stale/);
  assert.equal(await second, 2);
  assert.deepEqual(events, ['first', 'second']);
  await writesSettled();
});
