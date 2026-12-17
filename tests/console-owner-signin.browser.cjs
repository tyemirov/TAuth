// @ts-check
const assert = require("node:assert/strict");
const https = require("node:https");
const test = require("node:test");
const puppeteer = require("puppeteer");
const { googleScript } = require("./fixtures/console-google.cjs");

const home = process.env.TAUTH_CONSOLE_URL;
const api = process.env.TAUTH_CONSOLE_API;
const tenant = process.env.TAUTH_BROWSER_TENANT;
const app = process.env.TAUTH_BROWSER_APP;
const owner = process.env.TAUTH_BROWSER_OWNER_ID;
const providers = '#console-header [data-mpr-auth-actions="controls"]';
const appleProvider = providers + ' [data-mpr-auth-action="apple"]';
const emailProvider = providers + ' [data-mpr-auth-action="email"]';
const googleControl = providers + " #fixture-google-login";
const emailPanel = "#console-header [data-mpr-auth-email-panel]";

const linkedEmail = "console-linked@example.com";
const initialPassword = "first linked browser passphrase 46#";
const newPassword = "replacement browser passphrase 86#";

test(
  "owners confirm and link Google, Apple, and email and export a tenant key",
  { timeout: 65000 },
  async (t) => {
    const browser = await puppeteer.launch({
      headless: true,
      args: [
        "--no-sandbox",
        "--no-proxy-server",
        "--ignore-certificate-errors",
        "--host-resolver-rules=MAP *.tauth.test 127.0.0.1",
      ],
    });
    t.after(() => browser.close());
    const page = await browser.newPage();
    page.setDefaultTimeout(6500);
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setRequestInterception(true);
    let pauseApple = false;
    let appleRedirects = 0;
    let noLinkedMethods = false;
    page.on("request", (request) => {
      const target = new URL(request.url());
      if (
        noLinkedMethods &&
        request.method() === "GET" &&
        target.href === api + "/auth/account"
      ) {
        void request.respond({
          contentType: "application/json",
          headers: {
            "Access-Control-Allow-Origin": new URL(home).origin,
            "Access-Control-Allow-Credentials": "true",
          },
          body: JSON.stringify({ sign_in_methods: [] }),
        });
        return;
      }
      if (target.origin === "https://accounts.google.com") {
        void request.respond({
          contentType: "text/javascript",
          body: googleScript,
        });
        return;
      }
      if (
        target.origin === "https://appleid.apple.com" &&
        target.pathname === "/auth/authorize"
      ) {
        appleRedirects++;
        const callback = api + "/auth/apple/callback";
        const state = target.searchParams.get("state");
        const nonce = target.searchParams.get("nonce");
        if (
          target.searchParams.get("redirect_uri") !== callback ||
          !state ||
          !nonce
        ) {
          void request.respond({
            status: 400,
            body: "invalid Apple authorization request",
          });
          return;
        }
        if (pauseApple) {
          void request.respond({
            contentType: "text/html",
            body: '<main id="apple-authorization-fixture">Apple authorization</main>',
          });
          return;
        }
        const form = `<form method="post" action="${callback}">
        <input name="state" type="hidden" value="${state}">
        <input name="code" type="hidden" value="${nonce}">
        </form><script>document.forms[0].submit()</script>`;
        void request.respond({ contentType: "text/html", body: form });
        return;
      }
      void request.continue();
    });

    await page.setViewport({ width: 390, height: 740 });
    await page.goto(home);
    await page.waitForSelector(googleControl, { visible: true });
    await page.waitForSelector(appleProvider, { visible: true });
    await page.waitForSelector(emailProvider, { visible: true });
    assert.equal(await page.$("[data-mpr-auth-email-panel]"), null);
    assert.deepEqual(
      await page.$$eval(providers + " [data-mpr-auth-action]", (actions) => {
        const bounds = actions.map((action) => action.getBoundingClientRect());
        return {
          methods: actions.map((action) =>
            action.getAttribute("data-mpr-auth-action"),
          ),
          sameRow: new Set(bounds.map((box) => Math.round(box.top))).size === 1,
          inViewport: bounds.every(
            (box) => box.left >= 0 && box.right <= innerWidth,
          ),
        };
      }),
      {
        methods: ["google", "apple", "email"],
        sameRow: true,
        inViewport: true,
      },
    );
    await openEmailSignIn(page);
    await page.waitForSelector(emailPanel + ' input[name="password"]', {
      visible: true,
    });
    assert.equal(
      await page.$eval(emailPanel, (panel) => {
        const box = panel.getBoundingClientRect();
        return (
          getComputedStyle(panel).position === "static" &&
          box.left >= 0 &&
          box.right <= innerWidth
        );
      }),
      true,
    );
    await page.click(emailProvider);
    assert.equal(await page.$("[data-mpr-auth-email-panel]"), null);
    await page.setViewport({ width: 1100, height: 820 });
    await page.locator(googleControl).click();
    await assertCurrentOwner(page);
    await waitForAdminMenu(page, true);

    await queueTenantEdit(page, true, "24");
    await openLinkedMethods(page);
    pauseApple = true;
    await page.click("#link-apple");
    await page.evaluate(() => {
      window.fixtureEmail = "renamed-owner@example.com";
    });
    await page.locator("#owner-method-form #fixture-google-login").click();
    await page.waitForFunction(() =>
      document
        .getElementById("owner-methods-status")
        ?.textContent.includes("pending tenant edits"),
    );
    await waitForAdminMenu(page, false);
    await page.evaluate(() => {
      delete window.fixtureEmail;
    });
    await page.click("#owner-methods-dialog > form button");
    assert.equal(
      await page.$eval("#session-ttl", (input) => input.value),
      "24",
    );
    await applyQueuedTenantEdit(page, "24");
    pauseApple = false;

    // A new method needs a linked method to confirm it.
    noLinkedMethods = true;
    await openLinkedMethods(page);
    await page.waitForFunction(() =>
      document
        .getElementById("owner-methods-status")
        ?.textContent.includes("first sign in with a linked method"),
    );
    assert.deepEqual(
      await page.$$eval("#owner-methods-dialog [id^=link-]", (actions) =>
        actions.map((action) => [action.id, action.hidden, action.disabled]),
      ),
      [
        ["link-google", false, true],
        ["link-apple", false, true],
        ["link-password", false, true],
      ],
    );
    await page.click("#owner-methods-dialog > form button");
    noLinkedMethods = false;

    await openLinkedMethods(page);
    await page.click("#link-apple");
    await page.evaluate(() => {
      window.fixtureSubject = "unlinked-approval";
    });
    await page.locator("#owner-method-form #fixture-google-login").click();
    await page.waitForFunction(() =>
      document
        .getElementById("owner-methods-status")
        ?.textContent.includes("Confirmation failed"),
    );
    await page.evaluate(() => {
      delete window.fixtureSubject;
    });
    await page.locator("#owner-method-form #fixture-google-login").click();
    await page.waitForFunction(() =>
      document
        .getElementById("owner-methods-status")
        ?.textContent.includes("Apple sign-in linked"),
    );
    assert.equal(new URL(page.url()).search, "");
    assert.match(
      await page.$eval("#owner-methods-list", (list) => list.textContent),
      /Apple/,
    );
    await page.click("#owner-methods-dialog > form button");
    await assertCurrentOwner(page);

    await openLinkedMethods(page);
    await page.click("#link-password");
    await page.click('#owner-method-form [data-approve-link="apple"]');
    await page.click('#owner-method-form [data-confirm-owner-link="apple"]');
    await fillEmailForm(
      page,
      "#owner-method-form mpr-account-panel",
      linkedEmail,
      initialPassword,
    );
    await page.waitForFunction(() =>
      document
        .getElementById("owner-methods-status")
        .textContent.includes("Check your email"),
    );
    const link = await emailLink("/app/link/", linkedEmail);
    await page.goto(link);
    await page.waitForSelector('#challenge-control button[type="submit"]', {
      visible: true,
    });
    assert.equal(new URL(page.url()).hash, "");
    await page.click('#challenge-control button[type="submit"]');
    await assertCurrentOwner(page);
    await signOut(page);

    const target =
      home + "#app=" + app + "&tenant=" + tenant + "&section=integration";
    await page.goto(target);
    pauseApple = true;
    await openEmailSignIn(page);
    await page.type(emailPanel + ' input[name="password"]', "unused password");
    await page.evaluate(() => {
      window.addEventListener(
        "pageshow",
        (event) => {
          if (event.persisted)
            sessionStorage.setItem("fixture.apple-sign-in-restored", "1");
        },
        { once: true },
      );
    });
    await page.click(appleProvider);
    await page.waitForSelector("#apple-authorization-fixture");
    await page.goBack();
    pauseApple = false;
    await openEmailSignIn(page);
    assert.equal(
      await page.evaluate(() =>
        sessionStorage.getItem("fixture.apple-sign-in-restored"),
      ),
      "1",
    );
    assert.equal(
      await page.$eval(
        emailPanel + ' input[name="password"]',
        (field) => field.value,
      ),
      "",
    );
    await page.waitForSelector(appleProvider + ":not([disabled])", {
      visible: true,
    });
    await page.click(appleProvider);
    await assertCurrentOwner(page);
    assert.match(page.url(), /section=integration$/);

    // A provider draft blocks navigation while preserving the valid queued input.
    await queueTenantEdit(page, false, "25");
    pauseApple = true;
    await page.click("#export-session-key");
    await page.waitForSelector("#choose-apple", { visible: true });
    await page.click("#choose-apple");
    await page.waitForFunction(() =>
      document
        .getElementById("export-message")
        ?.textContent.includes("pending tenant edits"),
    );
    await page.click("#dismiss-export");
    assert.equal(
      await page.$eval("#session-ttl", (input) => input.value),
      "25",
    );
    assert.match(page.url(), /section=integration$/);
    await applyQueuedTenantEdit(page, "25");

    // An incomplete edit keeps the export dialog open with the reason.
    await page.$eval("#session-ttl", (input) => {
      input.value = "120";
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForSelector("#configuration-need:not([hidden])");
    await page.click("#export-session-key");
    await page.waitForSelector("#choose-apple", { visible: true });
    await page.click("#choose-apple");
    await page.waitForFunction(() =>
      document
        .getElementById("export-message")
        ?.textContent.includes("pending tenant edits"),
    );
    assert.equal(
      await page.$eval("#export-dialog", (dialog) => dialog.open),
      true,
    );
    await page.click("#dismiss-export");
    await page.$eval("#session-ttl", (input) => {
      input.value = "25";
      input.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
        "false",
    );

    await page.waitForSelector(
      "#integration-settings[open] #export-session-key",
      { visible: true },
    );
    // The Apple action flushes a queued save and retires its stale revision challenge.
    const redirectsBeforeSave = appleRedirects;
    await page.click("#export-session-key");
    await page.waitForSelector("#choose-apple", { visible: true });
    await page.evaluate(() => {
      const lifetime = document.getElementById("session-ttl");
      lifetime.value = "26";
      lifetime.dispatchEvent(new Event("input", { bubbles: true }));
      document.getElementById("choose-apple").click();
    });
    await page.waitForFunction(() =>
      document
        .getElementById("export-message")
        ?.textContent.includes("Start a new export for the active revision"),
    );
    assert.equal(appleRedirects, redirectsBeforeSave);
    assert.equal(
      await page.$eval("#session-ttl", (input) => input.value),
      "26",
    );
    await page.click("#dismiss-export");

    // Back from Apple can restore the same workspace document after its pagehide cleanup.
    await page.evaluate(() => {
      window.restoredFromApple = false;
      window.addEventListener(
        "pageshow",
        (event) => {
          window.restoredFromApple = event.persisted;
        },
        { once: true },
      );
    });
    await page.click("#export-session-key");
    await page.waitForSelector("#choose-apple", { visible: true });
    await page.click("#choose-apple");
    await page.waitForSelector("#apple-authorization-fixture");
    await page.goBack();
    assert.equal(await page.evaluate(() => window.restoredFromApple), true);
    await assertCurrentOwner(page);
    assert.match(page.url(), /section=integration$/);
    assert.equal(
      await page.$eval("#export-key", (element) => element.textContent),
      "",
    );
    pauseApple = false;

    await page.click("#export-session-key");
    await page.waitForSelector("#choose-apple", { visible: true });
    await page.click("#choose-apple");
    await assertKeyVisible(page);
    assert.equal(new URL(page.url()).search, "");
    await page.click("#dismiss-export");
    await page.waitForFunction(
      () => document.getElementById("export-key").textContent === "",
    );

    // A fresh Google export updates directory access in the running workspace.
    await page.evaluate(() => {
      window.fixtureEmail = "renamed-owner@example.com";
    });
    await page.click("#export-session-key");
    await page.locator("#reauth-google #fixture-google-login").click();
    await assertKeyVisible(page);
    await waitForAdminMenu(page, false);
    await page.click("#dismiss-export");
    await page.evaluate(() => {
      delete window.fixtureEmail;
    });
    await page.click("#export-session-key");
    await page.locator("#reauth-google #fixture-google-login").click();
    await assertKeyVisible(page);
    await waitForAdminMenu(page, true);
    await page.click("#dismiss-export");
    await signOut(page);

    await openEmailSignIn(page);
    await fillEmailForm(page, emailPanel, linkedEmail, initialPassword);
    await assertCurrentOwner(page);
    await page.click("#integration-settings > summary");
    await page.click("#export-session-key");
    await page.waitForSelector("#choose-password", { visible: true });
    await page.click("#choose-password");
    await page.type("#reauth-email", linkedEmail);
    await page.type("#reauth-password-input", "wrong console password");
    await page.click("#confirm-password");
    await page.waitForFunction(() =>
      document
        .getElementById("export-message")
        .textContent.includes("Confirmation failed"),
    );
    assert.equal(
      await page.$eval("#reauth-password-input", (field) => field.value),
      "",
    );
    // The first failed password attempt applies a one-second account backoff.
    await new Promise((resolve) => setTimeout(resolve, 1100));
    await page.type("#reauth-password-input", initialPassword);
    await page.click("#confirm-password");
    await assertKeyVisible(page);
    await page.click("#dismiss-export");
    await signOut(page);

    await openEmailSignIn(page);
    await page.click(emailPanel + " .mpr-auth-form__navigation");
    await page.type(emailPanel + ' input[name="email"]', linkedEmail);
    await page.click(emailPanel + ' button[type="submit"]');
    await page.goto(await emailLink("/app/reset/", linkedEmail));
    await page.waitForSelector('#challenge-control input[name="password"]');
    assert.equal(new URL(page.url()).hash, "");
    await page.type('#challenge-control input[name="password"]', newPassword);
    await page.click('#challenge-control button[type="submit"]');
    await assertCurrentOwner(page);
    await signOut(page);
    await openEmailSignIn(page);
    await fillEmailForm(page, emailPanel, linkedEmail, newPassword);
    await assertCurrentOwner(page);
    await signOut(page);

    // A matching verified email in a new password account does not grant directory access.
    const newEmail = "vtyemirov@gmail.com";
    await openEmailSignIn(page);
    const enroll = emailPanel + ' button[data-mpr-auth-email-mode="signup"]';
    await page.waitForSelector(enroll, { visible: true });
    await page.click(enroll);
    await fillEmailForm(page, emailPanel, newEmail, initialPassword);
    await page.goto(await emailLink("/app/verify/", newEmail));
    await page.waitForSelector('#challenge-control button[type="submit"]', {
      visible: true,
    });
    assert.equal(new URL(page.url()).hash, "");
    await page.click('#challenge-control button[type="submit"]');
    await page.waitForSelector("#workspace:not([hidden])");
    const profile = await ownerRecord(page);
    assert.notEqual(profile.id, owner);
    assert.equal(profile.administrator, false);
    assert.equal(await page.$(`[data-tenant="${tenant}"]`), null);

    // A password-only owner can approve a link to a distinct Google identity.
    await openLinkedMethods(page);
    await page.click("#link-google");
    await fillEmailForm(page, "#owner-method-form", newEmail, initialPassword);
    await page.evaluate(() => {
      window.fixtureSubject = "new-linked-google";
    });
    await page
      .locator("#owner-method-form mpr-account-panel #fixture-google-login")
      .click();
    await page.waitForFunction(() =>
      document
        .getElementById("owner-methods-status")
        ?.textContent.includes("Google sign-in linked"),
    );
    assert.equal((await ownerRecord(page)).id, profile.id);
    assert.deepEqual(errors, []);
  },
);

async function queueTenantEdit(page, enablePassword, lifetime) {
  await page.evaluate(
    async ({ api, tenant, enablePassword, lifetime }) => {
      const endpoint =
        api + "/api/management/tenants/" + tenant + "/configuration/providers";
      const current = await fetch(endpoint, { credentials: "include" });
      const response = await fetch(endpoint, {
        method: "PATCH",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-TAuth-CSRF": "1",
          "If-Match": current.headers.get("ETag"),
        },
        body: JSON.stringify({ password: { enabled: enablePassword } }),
      });
      if (!response.ok)
        throw new Error("Unable to stage the concurrent provider revision");
      const input = document.getElementById("session-ttl");
      input.value = lifetime;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    },
    { api, tenant, enablePassword, lifetime },
  );
  await page.waitForFunction(() =>
    document
      .getElementById("next-step")
      .textContent.includes("Your edits will save after activation"),
  );
}

async function applyQueuedTenantEdit(page, lifetime) {
  await page.click("#activate-configuration");
  await page.waitForFunction(
    async ({ api, tenant, lifetime }) => {
      const response = await fetch(
        api + "/api/management/tenants/" + tenant + "/configuration",
        { credentials: "include" },
      );
      const config = await response.json();
      return config.session_ttl === `${lifetime}m`;
    },
    {},
    { api, tenant, lifetime },
  );
}

async function openEmailSignIn(page) {
  await page.waitForSelector(emailProvider, { visible: true });
  await page.click(emailProvider);
  await page.waitForSelector(emailPanel + ' input[name="email"]', {
    visible: true,
  });
}

async function openLinkedMethods(page) {
  await page.waitForSelector('[data-mpr-user="trigger"]', { visible: true });
  await page.click('[data-mpr-user="trigger"]');
  await page.waitForSelector('[data-mpr-user-action="sign-in-methods"]', {
    visible: true,
  });
  await page.click('[data-mpr-user-action="sign-in-methods"]');
  await page.waitForSelector("#owner-methods-dialog[open]");
}

async function signOut(page) {
  await page.click('[data-mpr-user="trigger"]');
  await page.waitForSelector('[data-mpr-user="logout"]', { visible: true });
  await Promise.all([
    page.waitForNavigation({ waitUntil: "domcontentloaded" }),
    page.click('[data-mpr-user="logout"]'),
  ]);
  await page.waitForSelector("#signed-out:not([hidden])");
  await page.waitForSelector(emailProvider, { visible: true });
}

async function ownerRecord(page) {
  return page.evaluate(async (origin) => {
    const response = await fetch(origin + "/api/management/owner-account", {
      credentials: "include",
    });
    if (!response.ok) throw new Error("Could not read console owner");
    return response.json();
  }, api);
}

async function waitForAdminMenu(page, shown) {
  await page.waitForFunction(
    (shown) => {
      const menu = document
        .getElementById("console-user")
        ?.getAttribute("menu-items");
      return (
        !!menu &&
        JSON.parse(menu).some((item) => item.label === "Admin") === shown
      );
    },
    {},
    shown,
  );
}

async function assertCurrentOwner(page) {
  await page.waitForSelector("#workspace:not([hidden])");
  await page.waitForFunction(
    (id) => document.getElementById("tenant-id").textContent === id,
    {},
    tenant,
  );
  const profile = await ownerRecord(page);
  assert.equal(profile.id, owner);
  assert.equal(profile.administrator, true);
}

async function assertKeyVisible(page) {
  await page.waitForSelector("#export-key-panel:not([hidden])", {
    visible: true,
  });
  assert.equal(
    await page.$eval("#export-key", (element) => element.textContent),
    Buffer.from("customer-session-key").toString("base64"),
  );
}

async function fillEmailForm(page, scope, email, password) {
  await page.waitForSelector(scope + ' input[name="email"]', { visible: true });
  await page.type(scope + ' input[name="email"]', email);
  await page.type(scope + ' input[name="password"]', password);
  await page.click(scope + ' button[type="submit"]');
}

async function emailLink(path, recipient) {
  const mail = await new Promise((resolve, reject) => {
    https
      .get(
        process.env.TAUTH_OWNER_MAIL_URL,
        { rejectUnauthorized: false },
        (response) => {
          let json = "";
          response.setEncoding("utf8");
          response.on("data", (part) => {
            json += part;
          });
          response.on("end", () => {
            if (response.statusCode !== 200)
              reject(new Error("No console challenge email was delivered"));
            else resolve(JSON.parse(json));
          });
          response.on("error", reject);
        },
      )
      .on("error", reject);
  });
  assert.equal(mail.recipient, recipient);
  const address = mail.message
    .split(/\s+/)
    .find((part) => part.startsWith(new URL(path, home).href + "#"));
  assert.ok(
    address,
    "the delivered email contains the expected challenge link",
  );
  return address;
}
