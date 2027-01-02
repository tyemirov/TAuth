// @ts-check
"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const https = require("node:https");
const path = require("node:path");
const puppeteer = require("puppeteer");

/**
 * @param {string} url
 * @param {URLSearchParams} form
 * @returns {Promise<{status: number | undefined, body: string}>}
 */
function post(url, form) {
  return new Promise((resolve, reject) => {
    const request = https.request(url, { method: "POST", rejectUnauthorized: false, headers: { "Content-Type": "application/x-www-form-urlencoded" } }, response => {
      let body = "";
      response.on("data", chunk => { body += chunk; });
      response.on("end", () => resolve({ status: response.statusCode, body }));
      response.on("error", reject);
    });
    request.on("error", reject);
    request.end(form.toString());
  });
}

test("Apple cross-site form return reaches OAuth consent with Strict session cookies", { timeout: 90000 }, async (suite) => {
  const fixture = spawn("make", ["--no-print-directory", "test-apple-oauth-browser-server"], {
    cwd: path.join(__dirname, ".."),
    env: { ...process.env, TAUTH_APPLE_OAUTH_BROWSER_FIXTURE: "1" },
    stdio: ["pipe", "pipe", "pipe"],
  });
  const exit = new Promise(resolve => fixture.once("exit", resolve));
  let logs = "";
  const config = await new Promise((resolve, reject) => {
    const timeout = setTimeout(() => reject(new Error(`OAuth fixture startup failed: ${logs}`)), 45000);
    fixture.on("error", reject);
    fixture.on("exit", code => { clearTimeout(timeout); reject(new Error(`OAuth fixture exited ${code}: ${logs}`)); });
    fixture.stderr.on("data", chunk => { logs += chunk; });
    fixture.stdout.on("data", chunk => {
      logs += chunk;
      const match = logs.match(/APPLE_OAUTH_BROWSER_FIXTURE (\{[^\n]+\})/);
      if (match) { clearTimeout(timeout); resolve(JSON.parse(match[1])); }
    });
  });
  suite.after(async () => { await post(`${config.listener}/test/shutdown`, new URLSearchParams()); await exit; });
  // The issuer and Apple keep their public names, so the browser applies its real cross-site rules.
  const browser = await puppeteer.launch({ headless: true,
    args: ["--no-sandbox", "--ignore-certificate-errors", `--host-resolver-rules=MAP auth.example.com 127.0.0.1, MAP appleid.apple.com:443 ${new URL(config.apple).host}`],
    ...(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {}),
  });
  suite.after(() => browser.close());
  const page = await browser.newPage();
  const callbackOrigins = /** @type {Array<string | undefined>} */ ([]);
  await page.setRequestInterception(true);
  page.on("request", request => {
    if (new URL(request.url()).pathname === config.callbackPath) callbackOrigins.push(request.headers()["origin"]);
    if (request.url().startsWith(config.redirectURI + "?")) {
      void request.respond({ status: 200, contentType: "text/html", body: "<!doctype html><title>Resource client authorized</title>Authorization complete" });
    } else { void request.continue(); }
  });
  await page.goto(config.authorize);
  assert.equal(new URL(page.url()).pathname, "/oauth/login");
  await Promise.all([page.waitForNavigation(), page.click('a[href*="provider=apple"]')]);
  assert.equal(new URL(page.url()).origin, "https://appleid.apple.com");
  // The callback page continues by script, so a slow runner can be idle on it. A login failure stays on /oauth/login.
  await Promise.all([page.waitForFunction(() => location.pathname === "/oauth/consent", { timeout: 15000 }), page.click("#apple-approve")]);
  assert.deepEqual(callbackOrigins, ["https://appleid.apple.com"]);
  assert.equal(new URL(page.url()).origin, config.issuer);
  const cookies = await browser.defaultBrowserContext().cookies();
  for (const name of ["app_session_llm_proxy", "app_refresh_llm_proxy"]) {
    const cookie = cookies.find(candidate => candidate.name === name);
    assert.ok(cookie, `missing ${name}`);
    assert.equal(cookie.sameSite, "Strict");
    assert.equal(cookie.secure, true);
    assert.equal(cookie.httpOnly, true);
  }
  assert.equal(cookies.some(cookie => cookie.name.startsWith("__Host-tauth_apple_")), false, "the Apple credential outlived its sign-in");
  await Promise.all([page.waitForNavigation({ timeout: 10000 }), page.click('button[name="decision"][value="approve"]')]);
  const destination = new URL(page.url());
  assert.equal(destination.searchParams.get("state"), "cross-site-state");
  const code = destination.searchParams.get("code");
  assert.ok(code);
  const response = await post(`${config.listener}/oauth/token`, new URLSearchParams({ grant_type: "authorization_code", code, code_verifier: "b".repeat(43), client_id: config.clientID, resource: config.resource }));
  assert.equal(response.status, 200);
  assert.equal(JSON.parse(response.body).token_type, "Bearer");
});
