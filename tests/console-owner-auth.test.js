// @ts-check
const test = require("node:test");
const assert = require("node:assert/strict");
const { readFile } = require("node:fs/promises");
const { join } = require("node:path");

async function moduleFrom(name) {
  const source = await readFile(join(__dirname, "..", "web/app", name), "utf8");
  return import(
    "data:text/javascript;base64," + Buffer.from(source).toString("base64")
  );
}

test("console bootstrap checks the origin and discovers configured owner methods", async () => {
  const { consoleBootstrap } = await moduleFrom("client.js");
  const origin = "https://console.tauth.test";
  const value = {
    tenant_id: "tauth-console",
    console_origin: origin,
    google_web_client_id: "google-client",
    apple_enabled: true,
    password_enabled: true,
    password_signup_enabled: false,
  };
  assert.deepEqual(consoleBootstrap(value, origin), {
    tenantId: "tauth-console",
    clientId: "google-client",
    appleEnabled: true,
    passwordEnabled: true,
    passwordSignupEnabled: false,
  });
  assert.throws(
    () => consoleBootstrap(value, "https://other.tauth.test"),
    /origin/,
  );
  assert.throws(
    () => consoleBootstrap({ ...value, apple_enabled: "true" }, origin),
    /sign-in/,
  );
  assert.throws(
    () =>
      consoleBootstrap(
        { ...value, password_enabled: false, password_signup_enabled: true },
        origin,
      ),
    /sign-in/,
  );
});
