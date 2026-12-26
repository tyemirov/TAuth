// @ts-check
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFile } = require("node:fs/promises");
const { join } = require("node:path");
const { randomBytes } = require("node:crypto");

async function moduleFrom(name) {
  const source = await readFile(join(__dirname, "..", "web/app", name), "utf8");
  return import(
    "data:text/javascript;base64," + Buffer.from(source).toString("base64")
  );
}

const policy = { enabled: false, credential_configured: false, version: 1 };
const metadata = { ...policy, etag: '"application-invitations-1"' };
const token = () => "tauthi_" + randomBytes(32).toString("hex");

test("application invitation client requires the tenant, version, CSRF and idempotency key", async (t) => {
  const { Client } = await moduleFrom("client.js");
  const client = new Client("https://auth.example.test");
  const signal = new AbortController().signal;
  const seen = [];
  let body = policy;
  let etag = metadata.etag;
  t.mock.method(global, "fetch", async (url, options) => {
    seen.push({ url, options });
    return {
      ok: true,
      json: async () => body,
      headers: new Headers({ ETag: etag }),
    };
  });
  assert.deepEqual(
    await client.applicationInvitationPolicy("tenant/one", signal),
    metadata,
  );
  const credential = token();
  body = { ...policy, credential_configured: true, version: 2, credential };
  etag = '"application-invitations-2"';
  const issued = await client.changeApplicationInvitationPolicy(
    "tenant/one",
    metadata.etag,
    "rotate",
    "request-id",
    signal,
  );
  assert.ok(issued.credential === credential);
  assert.equal(issued.etag, etag);
  for (const { url, options } of seen) {
    assert.equal(
      url,
      "https://auth.example.test/api/management/tenants/tenant%2Fone/application-invitations",
    );
    assert.equal(options.credentials, "include");
    assert.equal(options.cache, "no-store");
    assert.equal(options.signal, signal);
  }
  assert.equal(seen[0].options.method, "GET");
  const { options } = seen[1];
  assert.equal(options.method, "POST");
  assert.equal(options.headers["If-Match"], metadata.etag);
  assert.equal(options.headers["X-TAuth-CSRF"], "1");
  assert.equal(options.headers["Idempotency-Key"], "request-id");
  assert.deepEqual(JSON.parse(options.body), { action: "rotate" });
  await assert.rejects(
    client.applicationInvitationPolicy("tenant", signal),
    /Invalid application invitation/,
  );
  await assert.rejects(
    client.changeApplicationInvitationPolicy(
      "tenant",
      etag,
      "disable",
      "id",
      signal,
    ),
    /Invalid application invitation/,
  );
  for (const bad of [
    { ...policy, enabled: "false" },
    { ...policy, credential_configured: 0 },
    { ...policy, version: 0 },
  ]) {
    body = bad;
    await assert.rejects(client.applicationInvitationPolicy("tenant", signal));
  }
  body = policy;
  etag = "";
  await assert.rejects(client.applicationInvitationPolicy("tenant", signal));
});

async function harness(overrides = {}) {
  const { ApplicationInvitations } = await moduleFrom(
    "application-invitations.js",
  );
  const events = [];
  const client = {
    applicationInvitationPolicy: async () => metadata,
    changeApplicationInvitationPolicy: async () => ({
      ...metadata,
      credential_configured: true,
      version: 2,
      etag: '"application-invitations-2"',
      credential: token(),
    }),
    ...overrides,
  };
  let secret = "";
  const access = new ApplicationInvitations({
    reveal: (value) => {
      secret = value;
    },
    render: (state) => events.push(structuredClone(state)),
    onUnauthorized: () => events.push("unauthorized"),
    newKey: () => "new-request",
  });
  const owner = new AbortController();
  await access.select("one", owner.signal, client);
  await access.setVisible(true);
  return { access, events, client, owner, revealed: () => secret !== "" };
}

test("application invitation owner controls clear the one-time credential on scope or version changes", async () => {
  const { access, events, client, owner, revealed } = await harness();
  await access.change("rotate");
  assert.equal(revealed(), true);
  assert.equal(
    events.some((event) => JSON.stringify(event).includes("tauthi_")),
    false,
  );
  await access.refresh();
  assert.equal(revealed(), false);
  await access.change("rotate");
  await access.setVisible(false);
  assert.equal(revealed(), false);
  await access.setVisible(true);
  await access.change("rotate");
  await access.select("two", owner.signal, client);
  assert.equal(revealed(), false);
  await access.change("rotate");
  owner.abort();
  assert.equal(revealed(), false);
  assert.equal(events.at(-1).policy, null);
});

test("application invitation late credential responses cannot cross tenants or trigger duplicate writes", async () => {
  let finish;
  let writes = 0;
  const { access, client, owner, revealed } = await harness({
    changeApplicationInvitationPolicy: async (
      tenant,
      etag,
      action,
      key,
      signal,
    ) => {
      writes++;
      assert.equal(tenant, "one");
      assert.equal(etag, metadata.etag);
      assert.equal(action, "rotate");
      assert.equal(key, "new-request");
      return new Promise((resolve) => {
        finish = () => {
          assert.equal(signal.aborted, true);
          resolve({ ...metadata, credential: token() });
        };
      });
    },
  });
  const first = access.change("rotate");
  await access.change("rotate");
  await access.select("two", owner.signal, client);
  finish();
  await first;
  assert.equal(writes, 1);
  assert.equal(revealed(), false);
});

test("application invitation control reconciles a conflict without repeating rotation and clears a rejected session", async () => {
  let writes = 0;
  let reads = 0;
  const { access, events, revealed } = await harness({
    applicationInvitationPolicy: async () => {
      reads++;
      if (reads === 3) throw { status: 401 };
      return metadata;
    },
    changeApplicationInvitationPolicy: async () => {
      writes++;
      throw { status: 412 };
    },
  });
  await access.change("rotate");
  assert.equal(writes, 1);
  assert.equal(reads, 2);
  assert.equal(revealed(), false);
  assert.match(events.at(-1).message, /changed/);
  await access.refresh();
  assert.ok(events.includes("unauthorized"));
});

test("application invitation rotation replay tells the owner to replace an unavailable credential", async () => {
  const { access, events, revealed } = await harness({
    changeApplicationInvitationPolicy: async () => ({
      ...metadata,
      credential_configured: true,
    }),
  });
  await access.change("rotate");
  assert.equal(revealed(), false);
  assert.match(events.at(-1).message, /Rotate/);
});

test("application invitation background reads keep the credential, controls and warnings", async () => {
  let read = async () => metadata;
  let current = metadata;
  const { access, events, revealed } = await harness({
    applicationInvitationPolicy: async () => read(),
    changeApplicationInvitationPolicy: async (tenant, etag, action) => {
      assert.equal(etag, current.etag);
      const version = current.version + 1;
      current = {
        ...current,
        version,
        etag: `"application-invitations-${version}"`,
        enabled: action === "enable" || current.enabled,
        credential_configured: true,
      };
      return action === "rotate"
        ? { ...current, credential: token() }
        : current;
    },
  });
  read = async () => current;
  await access.change("rotate");
  await access.change("enable");
  assert.equal(revealed(), true, "enabling erased the credential");
  assert.equal(events.at(-1).policy.enabled, true);

  const rendered = events.length;
  await access.refresh();
  assert.equal(events.length, rendered, "an unchanged read rendered again");
  assert.equal(revealed(), true);

  read = async () => {
    throw new Error("offline");
  };
  await access.refresh();
  assert.equal(revealed(), true, "a failed read erased the credential");
  assert.equal(events.at(-1).policy, null);
  assert.match(events.at(-1).message, /Could not read/);
  read = async () => current;
  await access.refresh();
  assert.equal(revealed(), true);
  assert.equal(events.at(-1).message, "");
  assert.equal(events.at(-1).policy.version, current.version);

  await access.change("revoke");
  assert.equal(revealed(), false);
});

test("application invitation warnings remain after an unchanged background read", async () => {
  const { access, events } = await harness({
    changeApplicationInvitationPolicy: async () => {
      throw { status: 412 };
    },
  });
  await access.change("rotate");
  await access.refresh();
  assert.match(events.at(-1).message, /changed/);
  assert.equal(events.at(-1).busy, false);
});

test("application invitation owner changes supersede a background read in progress", async () => {
  let finish;
  let read = async () => metadata;
  let writes = 0;
  const { access, events, revealed } = await harness({
    applicationInvitationPolicy: () => read(),
    changeApplicationInvitationPolicy: async () => {
      writes++;
      return {
        ...metadata,
        credential_configured: true,
        version: 2,
        etag: '"application-invitations-2"',
        credential: token(),
      };
    },
  });
  read = () =>
    new Promise((resolve) => {
      finish = () => resolve(metadata);
    });
  const pending = access.refresh();
  assert.equal(events.at(-1).busy, false);
  await access.change("rotate");
  finish();
  await pending;
  assert.equal(writes, 1);
  assert.equal(revealed(), true);
  assert.equal(events.at(-1).policy.version, 2);
});
