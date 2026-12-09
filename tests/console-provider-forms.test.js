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
const unconfiguredDelivery = { invitationURL: '', serverAddress: '', keyConfigured: false, connectionTimeout: 0, operationTimeout: 0 };
const configuredDelivery = { invitationURL: 'https://app.example.test/invite', serverAddress: 'pingwin.example.test:443', keyConfigured: true, connectionTimeout: 3, operationTimeout: 5 };
const deliveryValues = (overrides = {}) => ({
  invitationURL: 'https://app.example.test/invite', serverAddress: 'pingwin.example.test:443', apiKey: '',
  connectionTimeout: '3', operationTimeout: '5', ...overrides,
});
const unconfiguredApple = { configured: false, clientID: '', nativeClientIDs: [], teamID: '', keyID: '', redirectURI: '', keyConfigured: false };
const configuredApple = { configured: true, clientID: 'com.example.web', nativeClientIDs: ['com.example.ios'], teamID: 'TEAM123456', keyID: 'KEY1234567', redirectURI: 'https://auth.example.test/auth/apple/callback', keyConfigured: true };
const key = '-----BEGIN PRIVATE KEY-----\nMIGTAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBHkwdwIBAQQg\n-----END PRIVATE KEY-----\n';
const appleValues = (overrides = {}) => ({
  clientID: 'com.example.web', nativeClientIDs: 'com.example.ios', teamID: 'TEAM123456', keyID: 'KEY1234567',
  redirectURI: 'https://auth.example.test/auth/apple/callback', privateKey: '', ...overrides,
});
const noNulls = (value) => !JSON.stringify(value).includes('null');

test('first delivery setup needs every value and sends them together', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(deliveryPatch(unconfiguredDelivery, deliveryValues({ invitationURL: '' }), origins, false).problem,
    { field: 'delivery-invitation-url', message: 'Enter the invitation setup URL to save delivery settings.', missing: true });
  assert.equal(deliveryPatch(unconfiguredDelivery, deliveryValues(), origins, false).problem.field, 'delivery-api-key');
  const result = deliveryPatch(unconfiguredDelivery, deliveryValues({ apiKey: ' secret-key ' }), origins, false);
  assert.equal(result.problem, null);
  assert.deepEqual(result.body, { email_delivery: {
    password_invitation_url: 'https://app.example.test/invite', server_address: 'pingwin.example.test:443',
    api_key: 'secret-key', connection_timeout_seconds: 3, operation_timeout_seconds: 5,
  } });
  assert.ok(noNulls(result.body));
});

test('delivery changes send only changed fields and keep the saved key', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues(), origins, false), { body: null, problem: null });
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'https://app.example.test/join' }), origins, false).body,
    { email_delivery: { password_invitation_url: 'https://app.example.test/join' } });
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ operationTimeout: '9' }), origins, false).body,
    { email_delivery: { operation_timeout_seconds: 9 } });
  const moved = deliveryPatch(configuredDelivery, deliveryValues({ serverAddress: 'other.example.test:443' }), origins, false);
  assert.equal(moved.body, null);
  assert.deepEqual(moved.problem, { field: 'delivery-api-key', message: 'Enter the Pingwin API key for the new server address.', missing: true });
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ serverAddress: 'other.example.test:443', apiKey: 'next' }), origins, false).body,
    { email_delivery: { server_address: 'other.example.test:443', api_key: 'next' } });
});

test('delivery rejects pages off the tenant origins and invalid timeouts', async () => {
  const { deliveryPatch } = await moduleFrom('provider-payloads.js');
  for (const invitationURL of ['https://elsewhere.example.test/invite', 'http://app.example.test/invite', 'https://app.example.test/invite#form', 'not a url']) {
    const result = deliveryPatch(configuredDelivery, deliveryValues({ invitationURL }), origins, false);
    assert.equal(result.problem.field, 'delivery-invitation-url', invitationURL);
    assert.equal(result.problem.missing, false);
  }
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'http://localhost:3000/invite' }), ['http://localhost:3000'], true).problem, null);
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'http://localhost:3000/invite' }), ['http://localhost:3000'], false).problem.field, 'delivery-invitation-url');
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ invitationURL: 'http://app.example.test/invite' }), ['http://app.example.test'], true).problem.field, 'delivery-invitation-url');
  assert.deepEqual(deliveryPatch(configuredDelivery, deliveryValues({ connectionTimeout: '7200' }), origins, false).body,
    { email_delivery: { connection_timeout_seconds: 7200 } });
  for (const connectionTimeout of ['0', '-1', '2.5', 'abc', '99999999999999999999']) {
    const result = deliveryPatch(configuredDelivery, deliveryValues({ connectionTimeout }), origins, false);
    assert.equal(result.problem.field, 'delivery-connection-timeout', connectionTimeout);
    assert.equal(result.problem.missing, false);
  }
  assert.equal(deliveryPatch(configuredDelivery, deliveryValues({ serverAddress: 'pingwin example' }), origins, false).problem.field, 'delivery-server-address');
});

test('the first Apple save enables Apple and sends every credential', async () => {
  const { applePatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(applePatch(unconfiguredApple, appleValues(), false).problem,
    { field: 'apple-private-key', message: 'Choose the .p8 private key file to save Apple credentials.', missing: true });
  assert.equal(applePatch(unconfiguredApple, appleValues({ teamID: ' ' , privateKey: key }), false).problem.field, 'apple-team-id');
  const result = applePatch(unconfiguredApple, appleValues({ nativeClientIDs: 'com.example.ios\n\ncom.example.mac\n', privateKey: key }), false);
  assert.equal(result.problem, null);
  assert.deepEqual(result.body, { apple: {
    enabled: true, client_id: 'com.example.web', native_client_ids: ['com.example.ios', 'com.example.mac'],
    team_id: 'TEAM123456', key_id: 'KEY1234567', redirect_uri: 'https://auth.example.test/auth/apple/callback', private_key: key,
  } });
  assert.deepEqual(applePatch(unconfiguredApple, appleValues({ nativeClientIDs: '', privateKey: key }), false).body.apple.native_client_ids, []);
});

test('Apple changes send only changed fields and a replacement key', async () => {
  const { applePatch } = await moduleFrom('provider-payloads.js');
  assert.deepEqual(applePatch(configuredApple, appleValues(), false), { body: null, problem: null });
  assert.deepEqual(applePatch(configuredApple, appleValues({ teamID: 'NEXTTEAM01' }), false).body, { apple: { team_id: 'NEXTTEAM01' } });
  assert.deepEqual(applePatch(configuredApple, appleValues({ privateKey: key }), false).body, { apple: { private_key: key } });
  assert.deepEqual(applePatch(configuredApple, appleValues({ nativeClientIDs: '' }), false).body, { apple: { native_client_ids: [] } });
  assert.equal(applePatch(configuredApple, appleValues({ nativeClientIDs: 'com.example.ios\ncom.example.ios' }), false).problem.field, 'apple-native-clients');
  assert.equal(applePatch(configuredApple, appleValues({ redirectURI: 'http://auth.example.test/auth/apple/callback' }), false).problem.field, 'apple-redirect-uri');
  assert.equal(applePatch(configuredApple, appleValues({ redirectURI: '' }), false).problem.missing, true);
  for (const redirectURI of ['https://localhost/auth/apple/callback', 'https://127.0.0.1/auth/apple/callback', 'https://[::1]/auth/apple/callback'])
    assert.equal(applePatch(configuredApple, appleValues({ redirectURI }), false).problem.field, 'apple-redirect-uri', redirectURI);
  for (const redirectURI of ['http://localhost:8080/auth/apple/callback', 'http://auth.example.test/auth/apple/callback'])
    assert.deepEqual(applePatch(configuredApple, appleValues({ redirectURI }), true).body, { apple: { redirect_uri: redirectURI } }, redirectURI);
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
