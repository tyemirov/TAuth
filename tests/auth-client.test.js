// @ts-check
const test = require("node:test");
const assert = require("node:assert/strict");
const path = require("node:path");
const fs = require("node:fs/promises");
const vm = require("node:vm");
const { getEventListeners } = require("node:events");

function restoreHintKey(baseUrl, tenantId = "") {
  return `tauth.restore.v1:${encodeURIComponent(baseUrl)}:${encodeURIComponent(tenantId)}`;
}

function createStorage(initialEntries = {}) {
  const data = { ...initialEntries };
  return {
    data,
    getItem(key) {
      return Object.prototype.hasOwnProperty.call(data, key) ? data[key] : null;
    },
    setItem(key, value) {
      data[key] = String(value);
    },
    removeItem(key) {
      delete data[key];
    },
  };
}

async function loadAuthClient(fetchImpl, broadcastSink, options = {}) {
  const scriptPath = path.join(__dirname, "..", "web", "tauth.js");
  const source = await fs.readFile(scriptPath, "utf8");
  const resolvedOptions = options || {};
  const resolvedTenantId = resolvedOptions.tenantId;
  const resolvedOrigin =
    resolvedOptions.locationOrigin || "https://ui.example.com";
  const resolvedHref =
    resolvedOptions.locationHref || `${resolvedOrigin}/current-page?view=auth`;

  const broadcastChannels = [];
  class BroadcastChannel {
    constructor() {
      this.messageListeners = [];
      this.onmessage = null;
      broadcastChannels.push(this);
    }

    addEventListener(eventName, handler) {
      if (eventName !== "message") {
        return;
      }
      this.messageListeners.push(handler);
    }

    removeEventListener(eventName, handler) {
      if (eventName !== "message") {
        return;
      }
      const listenerIndex = this.messageListeners.indexOf(handler);
      if (listenerIndex >= 0) {
        this.messageListeners.splice(listenerIndex, 1);
      }
    }

    postMessage(message) {
      if (broadcastSink) {
        broadcastSink.push(message);
      }
      for (const channel of broadcastChannels) {
        if (channel === this) {
          continue;
        }
        channel.__dispatch(message);
      }
    }

    __dispatch(message) {
      const event = { data: message };
      if (typeof this.onmessage === "function") {
        this.onmessage(event);
      }
      for (const handler of this.messageListeners) {
        handler(event);
      }
    }
  }

  const context = {
    navigator: {
      locks: resolvedOptions.locks || {
        request: async (_name, operation) => operation(),
      },
    },
    fetch: fetchImpl,
    console,
    setTimeout,
    clearTimeout,
    Promise,
    URL,
    Request: global.Request,
    Headers: global.Headers,
    BroadcastChannel,
  };
  context.location = { origin: resolvedOrigin, href: resolvedHref };
  context.document = {
    currentScript: {
      getAttribute(attributeName) {
        if (attributeName === "data-tenant-id") {
          return resolvedTenantId || "";
        }
        return null;
      },
    },
    documentElement: {
      getAttribute(attributeName) {
        return null;
      },
    },
  };
  const localStorage = createStorage(resolvedOptions.storage || {});
  context.localStorage = localStorage;
  context.__localStorageData = localStorage.data;
  if (typeof resolvedTenantId === "string") {
    context.__TAUTH_TENANT_ID__ = resolvedTenantId;
  }
  context.window = context;
  context.window.location = context.location;
  context.__dispatchBroadcast = function dispatchBroadcast(message) {
    for (const channel of broadcastChannels) {
      channel.__dispatch(message);
    }
  };
  vm.createContext(context);
  vm.runInContext(source, context);
  return context;
}

function createResponse(status, body) {
  return {
    ok: status >= 200 && status < 300,
    status,
    async json() {
      return body;
    },
  };
}

function createFetchWithQueue(sequence) {
  const calls = [];
  const queue = [...sequence];
  const fetchImpl = async (requestUrl, options = {}) => {
    const next = queue.shift();
    if (!next) {
      throw new Error(`unexpected fetch call to ${requestUrl}`);
    }
    const headers = Object.assign({}, options.headers || {});
    calls.push({
      url: requestUrl,
      method: (options.method || "GET").toUpperCase(),
      headers,
      body: options.body,
    });
    if (typeof next === "function") {
      return next(requestUrl, options);
    }
    return createResponse(next.status, next.body);
  };
  fetchImpl.calls = calls;
  return fetchImpl;
}

function assertHeader(call, headerName, expectedValue) {
  assert.equal(
    call.headers && call.headers[headerName],
    expectedValue,
    `expected ${headerName} header`,
  );
}

function assertMissingHeader(call, headerName) {
  assert.equal(
    call.headers && call.headers[headerName],
    undefined,
    `expected ${headerName} header to be omitted`,
  );
}

test("auth client treats first logged-out visit as anonymous without auth probes", async () => {
  const fetch = createFetchWithQueue([]);
  const context = await loadAuthClient(fetch, []);

  let unauthenticatedCount = 0;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    onAuthenticated() {
      throw new Error("should not authenticate without a restore hint");
    },
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.equal(unauthenticatedCount, 1);
  assert.equal(context.getCurrentUser(), null);
  assert.equal(context.getAuthState(), "anonymous");
  assert.equal(fetch.calls.length, 0);
});

test("auth client restores from /auth/session when a restore hint exists", async () => {
  const profile = {
    user_id: "hinted-user",
    user_email: "hinted@example.com",
    display: "Hinted User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const context = await loadAuthClient(fetch, [], {
    storage: {
      [restoreHintKey("https://example.com")]: "1",
    },
  });

  let authenticatedProfile = null;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    onAuthenticated(received) {
      authenticatedProfile = received;
    },
    onUnauthenticated() {
      throw new Error("should restore from hint");
    },
  });

  assert.deepEqual(authenticatedProfile, profile);
  assert.equal(context.getAuthState(), "authenticated");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
  assert.equal(context.__localStorageData[restoreHintKey("https://example.com")], "1");
});

test("auth client passive bootstrap preserves restore hints for later pages", async () => {
  const fetch = createFetchWithQueue([]);
  const context = await loadAuthClient(fetch, [], {
    storage: {
      [restoreHintKey("https://example.com")]: "1",
    },
  });

  let unauthenticatedCount = 0;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "passive",
    onAuthenticated() {
      throw new Error("passive bootstrap should not authenticate");
    },
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.equal(unauthenticatedCount, 1);
  assert.equal(context.getAuthState(), "anonymous");
  assert.equal(fetch.calls.length, 0);
  assert.equal(context.__localStorageData[restoreHintKey("https://example.com")], "1");
});

test("auth client restores hinted expired sessions through session status", async () => {
  const profile = {
    user_id: "refresh-user",
    user_email: "refresh@example.com",
    display: "Refresh User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const events = [];
  const context = await loadAuthClient(fetch, events, {
    storage: {
      [restoreHintKey("https://example.com")]: "1",
    },
  });

  await context.initAuthClient({
    baseUrl: "https://example.com",
    onAuthenticated() {},
    onUnauthenticated() {
      throw new Error("should refresh hinted session");
    },
  });

  assert.equal(context.getAuthState(), "authenticated");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
  assert.deepEqual(events, ["refreshed"]);
});

test("auth client clears restore hints when hinted session status is unauthenticated", async () => {
  const fetch = createFetchWithQueue([{ status: 204, body: {} }]);
  const context = await loadAuthClient(fetch, [], {
    storage: {
      [restoreHintKey("https://example.com")]: "1",
    },
  });

  let unauthenticatedCount = 0;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    onAuthenticated() {
      throw new Error("should not authenticate");
    },
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.equal(unauthenticatedCount, 1);
  assert.equal(context.getAuthState(), "anonymous");
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
  assert.equal(context.__localStorageData[restoreHintKey("https://example.com")], undefined);
});

test("auth client reports hinted session service errors", async () => {
  const fetch = createFetchWithQueue([{ status: 403, body: {} }]);
  const context = await loadAuthClient(fetch, [], {
    storage: {
      [restoreHintKey("https://example.com")]: "1",
    },
  });

  const errors = [];
  await context.initAuthClient({
    baseUrl: "https://example.com",
    onAuthenticated() {
      throw new Error("should not authenticate");
    },
    onUnauthenticated() {
      throw new Error("should report an auth error instead");
    },
    onAuthError(error) {
      errors.push(error);
    },
  });

  assert.equal(fetch.calls.length, 1);
  assert.equal(context.getAuthState(), "error");
  assert.equal(errors.length, 1);
  assert.equal(errors[0].message, "tauth.profile_error");
  assert.equal(errors[0].status, 403);
});

test("auth client authenticates when /auth/session succeeds", async () => {
  const profile = {
    user_id: "user-123",
    user_email: "user@example.com",
    display: "Demo User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const events = [];
  const context = await loadAuthClient(fetch, events);

  let authenticatedProfile = null;
  let unauthenticatedCount = 0;

  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated(received) {
      authenticatedProfile = received;
    },
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.deepEqual(authenticatedProfile, profile);
  assert.equal(unauthenticatedCount, 0);
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
  assertMissingHeader(fetch.calls[0], "X-Client");
  assert.deepEqual(events, ["refreshed"]);
});

test("auth client accepts refresh-backed session status before authenticating", async () => {
  const profile = {
    user_id: "user-456",
    user_email: "second@example.com",
    display: "Second User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const events = [];
  const context = await loadAuthClient(fetch, events);

  let authenticatedProfile = null;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated(received) {
      authenticatedProfile = received;
    },
    onUnauthenticated() {
      throw new Error("should not surface unauthenticated after refresh");
    },
  });

  assert.deepEqual(authenticatedProfile, profile);
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
  assertMissingHeader(fetch.calls[0], "X-Client");
  assert.deepEqual(events, ["refreshed"]);
});

test("auth client surfaces unauthenticated when session status is anonymous", async () => {
  const fetch = createFetchWithQueue([{ status: 204, body: {} }]);
  const events = [];
  const context = await loadAuthClient(fetch, events);

  let authenticatedCount = 0;
  let unauthenticatedCount = 0;

  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated() {
      authenticatedCount += 1;
    },
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.equal(authenticatedCount, 0);
  assert.equal(unauthenticatedCount, 1);
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
  assertMissingHeader(fetch.calls[0], "X-Client");
  assert.deepEqual(events, []);
});

test("auth client clears cached profile when session status becomes anonymous", async () => {
  const profile = {
    user_id: "cached-user",
    user_email: "cached@example.com",
    display: "Cached User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 204, body: {} },
  ]);
  const context = await loadAuthClient(fetch, []);

  let unauthenticatedCount = 0;

  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.deepEqual(context.getCurrentUser(), profile);

  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.equal(unauthenticatedCount, 1);
  assert.equal(context.getCurrentUser(), null);
  assert.equal(fetch.calls.length, 2);
  assert.equal(fetch.calls[1].url, "https://example.com/auth/session");
});

test("auth client omits tenant header when tenant id is unset", async () => {
  const fetch = createFetchWithQueue([{ status: 204, body: {} }]);
  const events = [];
  const context = await loadAuthClient(fetch, events, {
    locationOrigin: "http://ui-origin.localhost",
  });

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {},
  });

  assert.equal(fetch.calls.length, 1);
  assertMissingHeader(fetch.calls[0], "X-TAuth-Tenant");
});

test("auth client rejects missing baseUrl", async () => {
  const fetch = createFetchWithQueue([{ status: 200, body: {} }]);
  const context = await loadAuthClient(fetch, []);

  await assert.rejects(
    context.initAuthClient({
      onAuthenticated() {},
      onUnauthenticated() {},
    }),
    /tauth\.missing_base_url/,
  );
  assert.equal(fetch.calls.length, 0);
});

test("auth client exposes endpoint map for core routes", async () => {
  const fetch = createFetchWithQueue([
    {
      status: 200,
      body: {
        user_id: "endpoint-user",
        user_email: "endpoint@example.com",
        display: "Endpoint User",
        roles: ["user"],
      },
    },
  ]);
  const context = await loadAuthClient(fetch, []);

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    onAuthenticated() {},
    onUnauthenticated() {},
  });

  const endpoints = context.getAuthEndpoints();
  const expected = {
    baseUrl: "https://auth.example.com",
    meUrl: "https://auth.example.com/me",
    sessionUrl: "https://auth.example.com/auth/session",
    refreshUrl: "https://auth.example.com/auth/refresh",
    logoutUrl: "https://auth.example.com/auth/logout",
    nonceUrl: "https://auth.example.com/auth/nonce",
    googleUrl: "https://auth.example.com/auth/google",
    appleStartUrl: "https://auth.example.com/auth/apple/start",
    passwordUrl: "https://auth.example.com/auth/password/login",
    passwordSignupUrl: "https://auth.example.com/auth/password/signup",
    passwordVerifyEmailUrl: "https://auth.example.com/auth/password/verify-email",
    passwordResetStartUrl: "https://auth.example.com/auth/password/reset/start",
    passwordResetCompleteUrl: "https://auth.example.com/auth/password/reset/complete",
    passwordChangeUrl: "https://auth.example.com/auth/account/password/change",
    passwordLinkStartUrl: "https://auth.example.com/auth/account/password/link/start",
    passwordLinkVerifyUrl: "https://auth.example.com/auth/account/password/link/verify",
    googleLinkUrl: "https://auth.example.com/auth/account/google/link",
    accountUnlinkUrl: "https://auth.example.com/auth/account/unlink",
    accountDisableUrl: "https://auth.example.com/auth/account/disable",
  };

  for (const [key, value] of Object.entries(expected)) {
    assert.equal(endpoints[key], value, `expected ${key} endpoint`);
  }
});

test("auth client builds tenant-aware Apple login URL", async () => {
  const fetch = createFetchWithQueue([]);
  const returnToUrl = "https://ui.example.com/library?mode=signin";
  const context = await loadAuthClient(fetch, [], {
    tenantId: "tenant-alpha",
    locationHref: returnToUrl,
  });

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "passive",
    onUnauthenticated() {},
  });

  const loginUrl = context.getAppleLoginUrl();
  assert.equal(
    loginUrl,
    "https://auth.example.com/auth/apple/start?tenant_id=tenant-alpha&return_to=https%3A%2F%2Fui.example.com%2Flibrary%3Fmode%3Dsignin",
  );

  const navigatedUrl = context.startAppleLogin();
  assert.equal(navigatedUrl, loginUrl);
  assert.equal(context.location.href, loginUrl);
  assert.equal(
    context.__localStorageData[
      restoreHintKey("https://auth.example.com", "tenant-alpha")
    ],
    "1",
  );
  assert.equal(fetch.calls.length, 0);
});

test("auth client requests nonce via helper", async () => {
  const profile = {
    user_id: "nonce-user",
    user_email: "nonce@example.com",
    display: "Nonce User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 200, body: { nonce: "nonce-123" } },
  ]);
  const context = await loadAuthClient(fetch, []);

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    tenantId: "tenant-alpha",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {},
  });

  const nonceToken = await context.requestNonce();

  assert.equal(nonceToken, "nonce-123");
  assert.equal(fetch.calls.length, 2);
  const nonceCall = fetch.calls[1];
  assert.equal(nonceCall.url, "https://auth.example.com/auth/nonce");
  assert.equal(nonceCall.method, "POST");
  assertHeader(nonceCall, "Content-Type", "application/json");
  assertHeader(nonceCall, "X-Requested-With", "XMLHttpRequest");
  assertHeader(nonceCall, "X-TAuth-Tenant", "tenant-alpha");
});

test("auth client nonce helper rejects non-200 responses", async () => {
  const profile = {
    user_id: "nonce-error-user",
    user_email: "nonce-error@example.com",
    display: "Nonce Error",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 500, body: { error: "server_error" } },
  ]);
  const context = await loadAuthClient(fetch, []);

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
  });

  await assert.rejects(
    context.requestNonce(),
    /tauth\.nonce_failed/,
  );
});

test("auth client nonce helper rejects invalid JSON payloads", async () => {
  const profile = {
    user_id: "nonce-invalid-user",
    user_email: "nonce-invalid@example.com",
    display: "Nonce Invalid",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    () => ({
      ok: true,
      status: 200,
      async json() {
        throw new Error("invalid_json");
      },
    }),
  ]);
  const context = await loadAuthClient(fetch, []);

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
  });

  await assert.rejects(
    context.requestNonce(),
    /tauth\.nonce_invalid/,
  );
});

for (const unavailableCount of [1, 2, 3, 4]) {
  test(`auth client retries nonce 503 responses with three increasing delays (${unavailableCount} failures)`, async () => {
    const fetch = createFetchWithQueue([
      ...Array.from({ length: unavailableCount }, () => ({ status: 503 })),
      { status: 200, body: { nonce: "recovered-nonce" } },
    ]);
    const context = await loadAuthClient(fetch, []);
    const delays = [];
    context.setTimeout = (callback, delay) => {
      delays.push(delay);
      queueMicrotask(callback);
      return 1;
    };
    vm.runInContext("Math.random = () => 0.5", context);
    await context.initAuthClient({ baseUrl: "https://auth.example.com", tenantId: "tenant-retry", bootstrapMode: "passive" });
    if (unavailableCount === 4) {
      await assert.rejects(context.requestNonce(), (error) => {
        assert.equal(error.message, "tauth.nonce_failed");
        assert.equal(error.status, undefined);
        return true;
      });
    } else {
      assert.equal(await context.requestNonce(), "recovered-nonce");
    }
    assert.equal(fetch.calls.length, Math.min(unavailableCount + 1, 4));
    assert.deepEqual(delays, [312.5, 625, 1250].slice(0, Math.min(unavailableCount, 3)));
    for (const call of fetch.calls) {
      assert.equal(call.url, "https://auth.example.com/auth/nonce");
      assert.equal(call.method, "POST");
      assertHeader(call, "X-TAuth-Tenant", "tenant-retry");
    }
  });
}

for (const status of [400, 401, 403, 408, 429, 500, 502, 504]) {
  test(`auth client nonce helper stops immediately on HTTP ${status}`, async () => {
    const fetch = createFetchWithQueue([{ status }]);
    const context = await loadAuthClient(fetch, []);
    context.setTimeout = () => assert.fail("terminal response scheduled a retry");
    await context.initAuthClient({ baseUrl: "https://auth.example.com", bootstrapMode: "passive" });
    await assert.rejects(context.requestNonce(), /tauth\.nonce_failed/);
    assert.equal(fetch.calls.length, 1);
  });
}

test("auth client nonce retries retain the original destination and tenant during reinitialization", async () => {
  const fetch = createFetchWithQueue([
    { status: 503 },
    { status: 200, body: { nonce: "old-tenant-nonce" } },
    { status: 200, body: { nonce: "new-tenant-nonce" } },
  ]);
  const context = await loadAuthClient(fetch, []);
  await context.initAuthClient({ baseUrl: "https://original.example.com", tenantId: "tenant-original", bootstrapMode: "passive" });
  let resolveDelay;
  context.setTimeout = (callback) => { resolveDelay = callback; return 1; };
  const pendingNonce = context.requestNonce();
  await new Promise(setImmediate);
  assert.equal(typeof resolveDelay, "function");
  await context.initAuthClient({ baseUrl: "https://replacement.example.com", tenantId: "tenant-replacement", bootstrapMode: "passive" });
  resolveDelay();
  assert.equal(await pendingNonce, "old-tenant-nonce");
  assert.equal(await context.requestNonce(), "new-tenant-nonce");
  assert.deepEqual(fetch.calls.map((call) => [call.url, call.headers["X-TAuth-Tenant"]]), [
    ["https://original.example.com/auth/nonce", "tenant-original"],
    ["https://original.example.com/auth/nonce", "tenant-original"],
    ["https://replacement.example.com/auth/nonce", "tenant-replacement"],
  ]);
});

test("auth client nonce helper stops immediately on network failure", async () => {
  const unavailable = new Error("network unavailable");
  const fetch = createFetchWithQueue([() => { throw unavailable; }]);
  const context = await loadAuthClient(fetch, []);
  context.setTimeout = () => assert.fail("network failure scheduled a retry");
  await context.initAuthClient({ baseUrl: "https://auth.example.com", bootstrapMode: "passive" });
  await assert.rejects(context.requestNonce(), (error) => error === unavailable);
  assert.equal(fetch.calls.length, 1);
});

test("auth client cancels nonce backoff with the original abort reason", async () => {
  const controller = new AbortController();
  const fetch = createFetchWithQueue([(_url, options) => {
    assert.equal(options.signal, controller.signal);
    return createResponse(503);
  }]);
  const context = await loadAuthClient(fetch, []);
  const staleLifecycle = new Error("mpr-ui.auth.stale_google_identity");
  const pendingTimers = new Map();
  const clearedTimers = [];
  context.setTimeout = (callback) => {
    pendingTimers.set(1, callback);
    return 1;
  };
  context.clearTimeout = (timer) => {
    clearedTimers.push(timer);
    pendingTimers.delete(timer);
  };
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "passive",
  });
  const pendingNonce = context.requestNonce(controller.signal);
  const cancellation = assert.rejects(pendingNonce, (error) => error === staleLifecycle);
  await new Promise(setImmediate);
  assert.equal(pendingTimers.size, 1);
  assert.equal(getEventListeners(controller.signal, "abort").length, 1);
  controller.abort(staleLifecycle);
  await new Promise(setImmediate);
  assert.deepEqual(clearedTimers, [1]);
  assert.equal(pendingTimers.size, 0);
  assert.equal(getEventListeners(controller.signal, "abort").length, 0);
  await cancellation;
  assert.equal(fetch.calls.length, 1);
});

test("auth client rejects an already aborted nonce request before sending it", async () => {
  const fetch = createFetchWithQueue([]);
  const context = await loadAuthClient(fetch, []);
  const controller = new AbortController();
  const reason = new Error("obsolete nonce request");
  controller.abort(reason);
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "passive",
  });
  await assert.rejects(context.requestNonce(controller.signal), (error) => error === reason);
  assert.equal(fetch.calls.length, 0);
});

test("auth client removes the nonce backoff listener before the next request", async () => {
  const controller = new AbortController();
  const fetch = createFetchWithQueue([
    { status: 503 },
    (_url, options) => {
      assert.equal(options.signal, controller.signal);
      assert.equal(getEventListeners(controller.signal, "abort").length, 0);
      return createResponse(200, { nonce: "recovered-nonce" });
    },
  ]);
  const context = await loadAuthClient(fetch, []);
  context.setTimeout = (callback) => {
    queueMicrotask(callback);
    return 1;
  };
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "passive",
  });
  assert.equal(await context.requestNonce(controller.signal), "recovered-nonce");
  assert.equal(fetch.calls.length, 2);
  assert.equal(getEventListeners(controller.signal, "abort").length, 0);
});

test("auth client checks cancellation after nonce backoff before retrying", async () => {
  const controller = new AbortController();
  const reason = new Error("obsolete nonce request");
  const fetch = createFetchWithQueue([{ status: 503 }]);
  const context = await loadAuthClient(fetch, []);
  context.setTimeout = (callback) => {
    queueMicrotask(() => {
      callback();
      controller.abort(reason);
    });
    return 1;
  };
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "passive",
  });
  await assert.rejects(context.requestNonce(controller.signal), (error) => error === reason);
  assert.equal(fetch.calls.length, 1);
  assert.equal(getEventListeners(controller.signal, "abort").length, 0);
});

test("auth client exchanges Google credential and updates profile", async () => {
  const initialProfile = {
    user_id: "initial-user",
    user_email: "initial@example.com",
    display: "Initial User",
    roles: ["user"],
  };
  const exchangedProfile = {
    user_id: "exchanged-user",
    user_email: "exchanged@example.com",
    display: "Exchanged User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: initialProfile },
    { status: 200, body: exchangedProfile },
  ]);
  const context = await loadAuthClient(fetch, []);

  const authenticatedProfiles = [];
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
    onAuthenticated(profile) {
      authenticatedProfiles.push(profile);
    },
    onUnauthenticated() {
      throw new Error("should authenticate");
    },
  });

  const responseProfile = await context.exchangeGoogleCredential({
    credential: "google-token",
    nonceToken: "nonce-456",
  });

  assert.deepEqual(responseProfile, exchangedProfile);
  assert.deepEqual(context.getCurrentUser(), exchangedProfile);
  assert.equal(authenticatedProfiles.length, 2);
  assert.deepEqual(authenticatedProfiles[1], exchangedProfile);

  assert.equal(fetch.calls.length, 2);
  const exchangeCall = fetch.calls[1];
  assert.equal(exchangeCall.url, "https://auth.example.com/auth/google");
  assert.equal(exchangeCall.method, "POST");
  assertHeader(exchangeCall, "Content-Type", "application/json");
  assertHeader(exchangeCall, "X-Requested-With", "XMLHttpRequest");
  assert.equal(
    exchangeCall.body,
    JSON.stringify({
      google_id_token: "google-token",
      nonce_token: "nonce-456",
    }),
  );
});

test("auth client exchanges password credentials and updates profile", async () => {
  const profile = {
    user_id: "email:user@example.com",
    user_email: "user@example.com",
    display: "Password User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
  ]);
  const context = await loadAuthClient(fetch, [], {
    tenantId: "tenant-alpha",
  });
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    onUnauthenticated() {},
  });

  const received = await context.exchangePasswordCredential({
    email: "user@example.com",
    password: "correct horse battery staple",
  });

  assert.deepEqual(received, profile);
  assert.deepEqual(context.getCurrentUser(), profile);
  const exchangeCall = fetch.calls[0];
  assert.equal(exchangeCall.url, "https://auth.example.com/auth/password/login");
  assert.equal(exchangeCall.method, "POST");
  assertHeader(exchangeCall, "Content-Type", "application/json");
  assertHeader(exchangeCall, "X-Requested-With", "XMLHttpRequest");
  assertHeader(exchangeCall, "X-TAuth-Tenant", "tenant-alpha");
  assert.deepEqual(JSON.parse(exchangeCall.body), {
    email: "user@example.com",
    password: "correct horse battery staple",
  });
});

test("auth client accepts a password invitation and starts the tenant session", async () => {
  const profile = {
    user_id: "invited-user",
    user_email: "invited@example.com",
    display: "Invited User",
    roles: ["user"],
  };
  const requests = [];
  const context = await loadAuthClient(async (url, options) => {
    requests.push({ url, options });
    return createResponse(200, profile);
  }, [], { tenantId: "invited-tenant" });
  const authenticated = [];
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    onAuthenticated(received) {
      authenticated.push(received);
    },
  });

  assert.equal(
    context.getAuthEndpoints().passwordInvitationAcceptanceUrl,
    "https://auth.example.com/auth/password/invitation-acceptances",
  );
  const received = await context.acceptPasswordInvitation({
    token: "invitation-secret",
    password: "new correct horse battery staple",
  });

  assert.deepEqual(received, profile);
  assert.deepEqual(context.getCurrentUser(), profile);
  assert.equal(context.getAuthState(), "authenticated");
  assert.deepEqual(authenticated, [profile]);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].url, "https://auth.example.com/auth/password/invitation-acceptances");
  assert.equal(requests[0].options.method, "POST");
  assert.equal(requests[0].options.credentials, "include");
  assert.equal(requests[0].options.headers["Content-Type"], "application/json");
  assert.equal(requests[0].options.headers["X-Requested-With"], "XMLHttpRequest");
  assert.equal(requests[0].options.headers["X-TAuth-Tenant"], "invited-tenant");
  assert.deepEqual(JSON.parse(requests[0].options.body), {
    token: "invitation-secret",
    password: "new correct horse battery staple",
  });
});

test("auth client rejects an invalid invitation without changing the current session", async () => {
  const existing = { user_id: "existing-user", user_email: "existing@example.com" };
  const fetch = createFetchWithQueue([
    { status: 200, body: existing },
    { status: 401, body: { error: "invalid_challenge" } },
  ]);
  const context = await loadAuthClient(fetch, []);
  const authenticated = [];
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
    onAuthenticated(profile) {
      authenticated.push(profile);
    },
  });

  await assert.rejects(
    context.acceptPasswordInvitation({ token: "expired-secret", password: "new correct horse battery staple" }),
    /invalid_challenge/,
  );
  assert.deepEqual(context.getCurrentUser(), existing);
  assert.equal(context.getAuthState(), "authenticated");
  assert.deepEqual(authenticated, [existing]);
  assert.equal(fetch.calls.length, 2);
});

test("auth client account management helpers post expected requests", async () => {
  const verifiedProfile = {
    user_id: "account:verified",
    user_email: "new@example.com",
    display: "New User",
    avatar_url: "https://example.com/avatar.png",
    roles: ["user"],
    state: "active",
  };
  const resetProfile = {
    user_id: "account:verified",
    user_email: "new@example.com",
    display: "Reset User",
    avatar_url: "https://example.com/avatar.png",
    roles: ["user"],
    state: "active",
  };
  const changedProfile = {
    user_id: "account:verified",
    user_email: "new@example.com",
    display: "Changed User",
    avatar_url: "https://example.com/avatar.png",
    roles: ["user"],
    state: "active",
  };
  const linkedProfile = {
    user_id: "account:verified",
    user_email: "new@example.com",
    display: "Linked User",
    avatar_url: "https://example.com/avatar.png",
    roles: ["user"],
    state: "active",
  };
  const googleLinkedProfile = {
    user_id: "account:verified",
    user_email: "new@example.com",
    display: "Google Linked User",
    avatar_url: "https://example.com/avatar.png",
    roles: ["user"],
    state: "active",
  };
  const unlinkedProfile = {
    user_id: "account:verified",
    user_email: "new@example.com",
    display: "Unlinked User",
    avatar_url: "https://example.com/avatar.png",
    roles: ["user"],
    state: "active",
  };
  const fetch = createFetchWithQueue([
    {
      status: 202,
      body: {
        status: "accepted",
        account_id: "account:verified",
        verification_token: "verify-token",
        expires_unix: 123,
      },
    },
    { status: 200, body: verifiedProfile },
    {
      status: 202,
      body: {
        status: "accepted",
        account_id: "account:verified",
        reset_token: "reset-token",
        expires_unix: 456,
      },
    },
    { status: 200, body: resetProfile },
    { status: 200, body: changedProfile },
    {
      status: 202,
      body: {
        status: "accepted",
        account_id: "account:verified",
        verification_token: "link-token",
        expires_unix: 789,
      },
    },
    { status: 200, body: linkedProfile },
    { status: 200, body: googleLinkedProfile },
    { status: 200, body: unlinkedProfile },
  ]);
  const context = await loadAuthClient(fetch, [], {
    tenantId: "tenant-alpha",
  });

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
  });

  const signupPayload = await context.signupPasswordCredential({
    email: "New@Example.com",
    password: "correct horse battery staple",
    displayName: "New User",
    avatarUrl: "https://example.com/avatar.png",
  });
  const verifyProfile = await context.verifyPasswordEmail({
    token: "verify-token",
  });
  const resetPayload = await context.startPasswordReset({
    email: "new@example.com",
  });
  const completedResetProfile = await context.completePasswordReset({
    token: "reset-token",
    password: "new correct horse battery staple",
  });
  const changedPasswordProfile = await context.changePassword({
    currentPassword: "new correct horse battery staple",
    newPassword: "newer correct horse battery staple",
  });
  const linkPayload = await context.startPasswordLink({
    email: "second@example.com",
    password: "second correct horse battery staple",
    displayName: "Second Email",
  });
  const verifiedLinkProfile = await context.verifyPasswordLink({
    token: "link-token",
  });
  const googleProfile = await context.linkGoogleCredential({
    credential: "google-token",
    nonceToken: "nonce-token",
  });
  const unlinked = await context.unlinkAccountIdentity({
    provider: "password",
    providerId: "second@example.com",
  });

  assert.equal(signupPayload.verification_token, "verify-token");
  assert.deepEqual(verifyProfile, verifiedProfile);
  assert.equal(resetPayload.reset_token, "reset-token");
  assert.deepEqual(completedResetProfile, resetProfile);
  assert.deepEqual(changedPasswordProfile, changedProfile);
  assert.equal(linkPayload.verification_token, "link-token");
  assert.deepEqual(verifiedLinkProfile, linkedProfile);
  assert.deepEqual(googleProfile, googleLinkedProfile);
  assert.deepEqual(unlinked, unlinkedProfile);
  assert.deepEqual(context.getCurrentUser(), unlinkedProfile);

  const expectedCalls = [
    [
      "https://auth.example.com/auth/password/signup",
      {
        email: "New@Example.com",
        password: "correct horse battery staple",
        display_name: "New User",
        avatar_url: "https://example.com/avatar.png",
      },
    ],
    [
      "https://auth.example.com/auth/password/verify-email",
      { token: "verify-token" },
    ],
    [
      "https://auth.example.com/auth/password/reset/start",
      { email: "new@example.com" },
    ],
    [
      "https://auth.example.com/auth/password/reset/complete",
      {
        token: "reset-token",
        password: "new correct horse battery staple",
      },
    ],
    [
      "https://auth.example.com/auth/account/password/change",
      {
        current_password: "new correct horse battery staple",
        new_password: "newer correct horse battery staple",
      },
    ],
    [
      "https://auth.example.com/auth/account/password/link/start",
      {
        email: "second@example.com",
        password: "second correct horse battery staple",
        display_name: "Second Email",
        avatar_url: "",
      },
    ],
    [
      "https://auth.example.com/auth/account/password/link/verify",
      { token: "link-token" },
    ],
    [
      "https://auth.example.com/auth/account/google/link",
      {
        google_id_token: "google-token",
        nonce_token: "nonce-token",
      },
    ],
    [
      "https://auth.example.com/auth/account/unlink",
      {
        provider: "password",
        provider_id: "second@example.com",
      },
    ],
  ];

  assert.equal(fetch.calls.length, expectedCalls.length);
  expectedCalls.forEach(([url, body], callIndex) => {
    const call = fetch.calls[callIndex];
    assert.equal(call.url, url);
    assert.equal(call.method, "POST");
    assertHeader(call, "Content-Type", "application/json");
    assertHeader(call, "X-Requested-With", "XMLHttpRequest");
    assertHeader(call, "X-TAuth-Tenant", "tenant-alpha");
    assert.deepEqual(JSON.parse(call.body), body);
  });
});

test("auth client disable account helper clears profile and broadcasts logout", async () => {
  const profile = {
    user_id: "account:disable",
    user_email: "disable@example.com",
    display: "Disable User",
    roles: ["user"],
    state: "active",
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 204, body: {} },
  ]);
  const events = [];
  const context = await loadAuthClient(fetch, events, {
    tenantId: "tenant-alpha",
  });

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
  });
  events.length = 0;

  await context.disableAccount();

  assert.equal(context.getCurrentUser(), null);
  assert.equal(context.getAuthState(), "anonymous");
  assert.deepEqual(events, ["logged_out"]);
  assert.equal(fetch.calls.length, 2);
  const disableCall = fetch.calls[1];
  assert.equal(disableCall.url, "https://auth.example.com/auth/account/disable");
  assert.equal(disableCall.method, "POST");
  assertHeader(disableCall, "X-Requested-With", "XMLHttpRequest");
  assertHeader(disableCall, "X-TAuth-Tenant", "tenant-alpha");
});

test("account actions name the user that the page displays", async () => {
  const profile = {
    user_id: "displayed-user",
    user_email: "displayed@example.com",
    display: "Displayed User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 200, body: profile },
    { status: 200, body: profile },
    { status: 200, body: { status: "accepted" } },
    { status: 204, body: {} },
  ]);
  const context = await loadAuthClient(fetch, []);
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
  });

  await context.changePassword({ currentPassword: "old", newPassword: "new" });
  await context.unlinkAccountIdentity({ provider: "google", providerId: "subject" });
  await context.startPasswordLink({ email: "second@example.com", password: "new" });
  await context.disableAccount();

  const [session, change, unlink, link, disable] = fetch.calls;
  for (const call of [change, unlink, disable]) {
    assertHeader(call, "X-TAuth-Expected-User", "displayed-user");
  }
  for (const call of [session, link]) {
    assertMissingHeader(call, "X-TAuth-Expected-User");
  }
});

test("account actions omit the expected user without a profile", async () => {
  const fetch = createFetchWithQueue([{ status: 204, body: {} }]);
  const context = await loadAuthClient(fetch, []);
  await context.initAuthClient({ baseUrl: "https://auth.example.com" });

  await context.disableAccount();

  assertMissingHeader(fetch.calls[0], "X-TAuth-Expected-User");
});

test("an expected user mismatch rejects the action and keeps the profile", async () => {
  const profile = {
    user_id: "displayed-user",
    user_email: "displayed@example.com",
    display: "Displayed User",
    roles: ["user"],
  };
  const mismatch = { status: 412, body: { error: "expected_user_mismatch" } };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    mismatch,
    mismatch,
    mismatch,
  ]);
  const events = [];
  const context = await loadAuthClient(fetch, events);
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
  });
  events.length = 0;

  for (const action of [
    () => context.changePassword({ currentPassword: "old", newPassword: "new" }),
    () => context.unlinkAccountIdentity({ provider: "google", providerId: "subject" }),
    () => context.disableAccount(),
  ]) {
    await assert.rejects(action, /^Error: expected_user_mismatch$/);
  }
  assert.deepEqual(context.getCurrentUser(), profile);
  assert.equal(context.getAuthState(), "authenticated");
  assert.deepEqual(events, []);
});

test("auth client exchange helper surfaces server error codes", async () => {
  const profile = {
    user_id: "exchange-error-user",
    user_email: "exchange-error@example.com",
    display: "Exchange Error",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 401, body: { error: "auth.login.invalid_nonce" } },
  ]);
  const context = await loadAuthClient(fetch, []);

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
  });

  await assert.rejects(
    context.exchangeGoogleCredential({
      credential: "google-token",
      nonceToken: "nonce-456",
    }),
    /auth\.login\.invalid_nonce/,
  );
});

test("auth client exchange helper rejects invalid JSON payloads", async () => {
  const profile = {
    user_id: "exchange-invalid-user",
    user_email: "exchange-invalid@example.com",
    display: "Exchange Invalid",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    () => ({
      ok: true,
      status: 200,
      async json() {
        throw new Error("invalid_json");
      },
    }),
  ]);
  const context = await loadAuthClient(fetch, []);

  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    bootstrapMode: "eager",
  });

  await assert.rejects(
    context.exchangeGoogleCredential({
      credential: "google-token",
      nonceToken: "nonce-456",
    }),
    /tauth\.exchange_failed/,
  );
});

test("initAuthClient attaches tenant override header when configured", async () => {
  const profile = {
    user_id: "tenant-user",
    user_email: "tenant@example.com",
    display: "Tenant User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const context = await loadAuthClient(fetch);

  await context.initAuthClient({
    baseUrl: "https://tenant.example.com",
    tenantId: "demo-tenant",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {
      throw new Error("should authenticate");
    },
  });

  assert.equal(fetch.calls.length, 1);
  const headers = fetch.calls[0].headers || {};
  assert.equal(headers["X-TAuth-Tenant"], "demo-tenant");
});

test("apiFetch sends tenant header during refresh cycle only", async () => {
  const fetch = createFetchWithQueue([
    { status: 204, body: {} }, // init /auth/session
    { status: 401, body: {} }, // apiFetch initial attempt
    { status: 204, body: {} }, // refresh
    { status: 200, body: {} }, // retry
  ]);
  const context = await loadAuthClient(fetch);

  await context.initAuthClient({
    baseUrl: "https://tenant.example.com",
    tenantId: "tenant-blue",
    bootstrapMode: "eager",
    onUnauthenticated() {},
  });

  fetch.calls.length = 0;

  await context.apiFetch("https://tenant.example.com/resource", { method: "GET" });

  assert.equal(fetch.calls.length, 3);
  const initialCallHeaders = fetch.calls[0].headers || {};
  assert.equal(initialCallHeaders["X-TAuth-Tenant"], undefined);

  const refreshCall = fetch.calls[1];
  assert.equal(refreshCall.url, "https://tenant.example.com/auth/refresh");
  assert.equal(refreshCall.headers["X-TAuth-Tenant"], "tenant-blue");

  const retryCallHeaders = fetch.calls[2].headers || {};
  assert.equal(retryCallHeaders["X-TAuth-Tenant"], undefined);
});

test("initAuthClient uses detected tenant id when option omitted", async () => {
  const profile = {
    user_id: "detected-user",
    user_email: "detected@example.com",
    display: "Detected User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const context = await loadAuthClient(fetch, [], {
    tenantId: "script-tenant",
  });

  await context.initAuthClient({
    baseUrl: "https://tenant.example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {
      throw new Error("should authenticate with detected tenant");
    },
  });

  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].headers["X-TAuth-Tenant"], "script-tenant");
});

test("setAuthTenantId before init configures tenant header", async () => {
  const profile = {
    user_id: "pref-user",
    user_email: "pref@example.com",
    display: "Preferred User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const context = await loadAuthClient(fetch);

  context.setAuthTenantId("pref-tenant");
  await context.initAuthClient({
    baseUrl: "https://tenant.example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {
      throw new Error("should authenticate with preferred tenant");
    },
  });

  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].headers["X-TAuth-Tenant"], "pref-tenant");
});

test("setAuthTenantId after init updates future auth requests", async () => {
  const profile = {
    user_id: "switch-user",
    user_email: "switch@example.com",
    display: "Switch User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: profile },
    { status: 204, body: {} },
  ]);
  const context = await loadAuthClient(fetch);

  await context.initAuthClient({
    baseUrl: "https://tenant.example.com",
    tenantId: "tenant-one",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {},
  });
  assert.equal(fetch.calls[0].headers["X-TAuth-Tenant"], "tenant-one");

  context.setAuthTenantId("tenant-two");
  await context.logout();

  assert.equal(fetch.calls.length, 2);
  assert.equal(fetch.calls[1].url, "https://tenant.example.com/auth/logout");
  assert.equal(fetch.calls[1].headers["X-TAuth-Tenant"], "tenant-two");
});

test("auth client syncs profile on refreshed broadcast", async () => {
  const firstProfile = {
    user_id: "initial-user",
    user_email: "initial@example.com",
    display: "Initial User",
    roles: ["user"],
  };
  const refreshedProfile = {
    user_id: "refreshed-user",
    user_email: "refreshed@example.com",
    display: "Refreshed User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([
    { status: 200, body: firstProfile },
    { status: 200, body: refreshedProfile },
  ]);
  const context = await loadAuthClient(fetch);

  const authenticatedProfiles = [];
  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated(profile) {
      authenticatedProfiles.push(profile);
    },
    onUnauthenticated() {
      throw new Error("should stay authenticated");
    },
  });

  context.__dispatchBroadcast("refreshed");
  await new Promise((resolve) => setTimeout(resolve, 0));

  assert.equal(authenticatedProfiles.length, 2);
  assert.deepEqual(authenticatedProfiles[1], refreshedProfile);
  assert.equal(fetch.calls.length, 2);
});

test("auth client clears state when session status lacks a profile", async () => {
  const fetch = createFetchWithQueue([{ status: 204, body: {} }]);
  const context = await loadAuthClient(fetch);

  let unauthenticatedCount = 0;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated() {
      throw new Error("should not authenticate with missing profile");
    },
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  assert.equal(unauthenticatedCount, 1);
  assert.equal(context.getCurrentUser(), null);
  assert.equal(fetch.calls.length, 1);
  assert.equal(fetch.calls[0].url, "https://example.com/auth/session");
});

test("auth client clears state on logged_out broadcast", async () => {
  const profile = {
    user_id: "logout-user",
    user_email: "logout@example.com",
    display: "Logout User",
    roles: ["user"],
  };
  const fetch = createFetchWithQueue([{ status: 200, body: profile }]);
  const context = await loadAuthClient(fetch);

  let unauthenticatedCount = 0;
  await context.initAuthClient({
    baseUrl: "https://example.com",
    bootstrapMode: "eager",
    onAuthenticated() {},
    onUnauthenticated() {
      unauthenticatedCount += 1;
    },
  });

  context.__dispatchBroadcast("logged_out");
  await new Promise((resolve) => setTimeout(resolve, 0));

  assert.equal(unauthenticatedCount, 1);
  assert.equal(context.getCurrentUser(), null);
  assert.equal(fetch.calls.length, 1);
});

function createQueuedLocks() {
  const tails = new Map();
  return {
    request(name, operation) {
      const previous = tails.get(name) || Promise.resolve();
      const result = previous.then(operation);
      tails.set(name, result.catch(() => {}));
      return result;
    },
  };
}

const googleCredentialInput = { credential: "google-token", nonceToken: "nonce" };
const challengeInput = { token: "challenge-token" };
const newPasswordInput = { token: "challenge-token", password: "new-password-123" };

for (const [helperName, input, requestPath] of [
  ["exchangeGoogleCredential", googleCredentialInput, "/auth/google"],
  [
    "exchangePasswordCredential",
    { email: "user@example.com", password: "password-123" },
    "/auth/password/login",
  ],
  ["verifyPasswordEmail", challengeInput, "/auth/password/verify-email"],
  ["completePasswordReset", newPasswordInput, "/auth/password/reset/complete"],
  ["acceptPasswordInvitation", newPasswordInput, "/auth/password/invitation-acceptances"],
  [
    "changePassword",
    { currentPassword: "password-123", newPassword: "new-password-123" },
    "/auth/account/password/change",
  ],
  ["verifyPasswordLink", challengeInput, "/auth/account/password/link/verify"],
  ["linkGoogleCredential", googleCredentialInput, "/auth/account/google/link"],
  [
    "unlinkAccountIdentity",
    { provider: "password", providerId: "user@example.com" },
    "/auth/account/unlink",
  ],
  ["disableAccount", undefined, "/auth/account/disable"],
  ["logout", undefined, "/auth/logout"],
]) {
  test(`${helperName} waits for a refresh in another tab`, async () => {
    const locks = createQueuedLocks();
    const initOptions = {
      baseUrl: "https://auth.example.com",
      tenantId: "tenant",
      bootstrapMode: "passive",
      onAuthenticated() {},
      onUnauthenticated() {},
    };
    let finishRefresh;
    const refreshResponse = new Promise((resolve) => {
      finishRefresh = () => resolve(createResponse(204, null));
    });
    const refreshingFetch = createFetchWithQueue([
      { status: 401, body: null },
      () => refreshResponse,
      { status: 200, body: {} },
    ]);
    const changingFetch = createFetchWithQueue([
      { status: 200, body: { user_id: "second-user" } },
    ]);
    const refreshingTab = await loadAuthClient(refreshingFetch, null, { locks });
    const changingTab = await loadAuthClient(changingFetch, null, { locks });
    await refreshingTab.initAuthClient(initOptions);
    await changingTab.initAuthClient(initOptions);

    const apiResult = refreshingTab.apiFetch("https://api.example.com/data");
    await new Promise(setImmediate);
    assert.equal(refreshingFetch.calls.length, 2);

    const changeResult = changingTab[helperName](input);
    await new Promise(setImmediate);
    assert.equal(changingFetch.calls.length, 0);

    finishRefresh();
    await Promise.all([apiResult, changeResult]);
    assert.deepEqual(
      changingFetch.calls.map((call) => call.url),
      [`https://auth.example.com${requestPath}`],
    );
  });
}

test("logout clears the profile and releases the lock after a network failure", async () => {
  const locks = createQueuedLocks();
  const fetch = createFetchWithQueue([
    () => {
      throw new Error("offline");
    },
    { status: 200, body: { user_id: "user" } },
  ]);
  const context = await loadAuthClient(fetch, null, { locks });
  await context.initAuthClient({
    baseUrl: "https://auth.example.com",
    tenantId: "tenant",
    bootstrapMode: "passive",
    onAuthenticated() {},
    onUnauthenticated() {},
  });
  await context.logout();
  assert.equal(context.getCurrentUser(), null);
  await context.exchangeGoogleCredential(googleCredentialInput);
  assert.equal(fetch.calls.length, 2);
});
