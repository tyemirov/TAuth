// @ts-check
const test = require("node:test");
const assert = require("node:assert/strict");
const puppeteer = require("puppeteer");
const https = require("node:https");
const fs = require("node:fs");
const path = require("node:path");
const crypto = require("node:crypto");
const os = require("node:os");

const { googleScript } = require("./fixtures/console-google.cjs");

// Chrome can drop a page's DevTools session when a navigation puts a page in
// the back-forward cache. Puppeteer then waits for events that never arrive.
const BACK_FORWARD_CACHE_OFF = "--disable-features=BackForwardCache";

/**
 * @param {import("node:test").TestContext} t
 * @param {string[]} [extraArgs]
 */
async function launchConsoleBrowser(t, extraArgs = []) {
  const browser = await puppeteer.launch({
    headless: true,
    args: [
      "--no-sandbox",
      "--no-proxy-server",
      "--ignore-certificate-errors",
      "--host-resolver-rules=MAP *.tauth.test 127.0.0.1, MAP *.customer.test 127.0.0.1",
      ...extraArgs,
    ],
  });
  t.after(() => browser.close());
  return browser;
}

test(
  "owner invitation view sends, retries, and clears tenant-scoped state",
  { timeout: 30000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setRequestInterception(true);
    const invitationFixture = new Map();
    const invitationRequests = [];
    let failNextInvitation = false;
    const corsHeaders = {
      "access-control-allow-origin": new URL(process.env.TAUTH_CONSOLE_URL)
        .origin,
      "access-control-allow-credentials": "true",
    };
    page.on("request", (request) => {
      if (
        /\/api\/management\/tenants\/[^/]+\/invitations$/.test(request.url())
      ) {
        const id = decodeURIComponent(
          new URL(request.url()).pathname.split("/").at(-2),
        );
        const items = invitationFixture.get(id) || [];
        if (request.method() === "GET") {
          void request.respond({
            status: 200,
            contentType: "application/json",
            headers: corsHeaders,
            body: JSON.stringify({ enabled: true, items, requirements: [] }),
          });
          return;
        }
        if (request.method() === "POST") {
          const email = JSON.parse(request.postData()).email;
          invitationRequests.push({
            id,
            email,
            key: request.headers()["idempotency-key"],
          });
          if (failNextInvitation) {
            failNextInvitation = false;
            void request.abort("failed");
            return;
          }
          if (items.some((item) => item.email === email)) {
            void request.respond({
              status: 409,
              contentType: "application/json",
              headers: corsHeaders,
              body: JSON.stringify({
                code: "management.invitation_conflict",
                message: "Invitation conflict",
              }),
            });
            return;
          }
          const item = {
            id: `browser-invitation-${invitationRequests.length}`,
            email,
            created_at: new Date().toISOString(),
            expires_at: new Date(Date.now() + 86400000).toISOString(),
            delivery_status: "queued",
          };
          invitationFixture.set(id, [item, ...items]);
          void request.respond({
            status: 201,
            contentType: "application/json",
            headers: corsHeaders,
            body: JSON.stringify(item),
          });
          return;
        }
      }
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else {
        void request.continue();
      }
    });

    await page.goto(process.env.TAUTH_CONSOLE_URL);
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    await page.click('[data-tenant="imported-browser"]');
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "imported-browser",
    );
    const invitationTenant = "imported-browser";
    await page.click('[data-section="invitations"]');
    await page.waitForSelector("#invitations:not([hidden])");
    // Send stays off until the address is complete, and the form says why.
    const waitForRecipient = (message) =>
      page.waitForFunction(
        (expected) =>
          !document.getElementById("invitation-email").disabled &&
          document.getElementById("send-invitation").disabled ===
            (expected !== "") &&
          document.getElementById("invitation-need").textContent === expected,
        {},
        message,
      );
    await waitForRecipient("Enter the recipient's email address.");
    assert.equal(
      await page.$eval("#configuration", (node) => node.hidden),
      true,
    );
    assert.equal(invitationRequests.length, 0);
    await page.type("#invitation-email", "reader@");
    await waitForRecipient(
      "Enter a complete email address, such as name@example.com.",
    );
    await page.type("#invitation-email", "example.test");
    await waitForRecipient("");
    await page.click("#send-invitation");
    await page.waitForFunction(() =>
      document.querySelector('#invitation-list [data-status="queued"]'),
    );
    assert.equal(invitationRequests[0].id, invitationTenant);
    assert.ok(invitationRequests[0].key);
    assert.equal(
      await page.$eval("#invitation-email", (node) => node.value),
      "",
    );
    invitationFixture.get(invitationTenant)[0].delivery_status = "sent";
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await page.waitForFunction(() =>
      document.querySelector('#invitation-list [data-status="sent"]'),
    );
    const sentInvitations = invitationRequests.length;
    await page.type("#invitation-email", "Reader@example.test");
    await waitForRecipient("This person already has an invitation.");
    await page.keyboard.press("Enter");
    assert.equal(invitationRequests.length, sentInvitations);
    assert.equal(
      await page.$eval("#invitations-error", (node) => node.textContent),
      "",
    );
    await page.$eval("#invitation-email", (node) => {
      node.value = "uncertain@example.test";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    failNextInvitation = true;
    await page.click("#send-invitation");
    await page.waitForFunction(() =>
      document
        .getElementById("invitations-error")
        .textContent.includes("fetch"),
    );
    const uncertainKey = invitationRequests.at(-1).key;
    await page.click("#send-invitation");
    await page.waitForFunction(
      () => document.querySelectorAll("#invitation-list li").length === 2,
    );
    assert.equal(invitationRequests.at(-1).key, uncertainKey);
    const pending = {
      ...invitationFixture.get(invitationTenant)[0],
      id: "registered-by-application",
      delivery_status: "registered",
      email: "registered@example.test",
    };
    invitationFixture.get(invitationTenant).push(pending);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await page.waitForSelector('#invitation-list [data-status="registered"]');
    assert.match(
      await page.$eval(
        '#invitation-list [data-status="registered"]',
        (node) => node.textContent,
      ),
      /Registered.*pending/,
    );

    // The owner permission uses the actual service, separately from the
    // invitation list fixture. Issuing a credential does not opt in the App.
    const policyToggle = "#application-invitations-enabled";
    const credentials = "#application-invitation-credential";
    const openPolicy = async () => {
      const selector = "#application-invitations";
      if (!(await page.$eval(selector, (node) => node.open)))
        await page.click(selector + " > summary");
      await page.waitForSelector(policyToggle + ":enabled", { visible: true });
    };
    const waitForPolicy = (enabled, configured) =>
      page.waitForFunction(
        (allow, configured) => {
          const toggle = document.getElementById(
            "application-invitations-enabled",
          );
          const rotate = document.getElementById("issue-invitation-credential");
          return (
            !toggle.disabled &&
            toggle.checked === allow &&
            rotate.textContent.trim() ===
              (configured ? "Rotate credential" : "Issue credential")
          );
        },
        {},
        enabled,
        configured,
      );
    await openPolicy();
    await waitForPolicy(false, false);
    await page.click("#issue-invitation-credential");
    await waitForPolicy(false, true);
    await page.waitForSelector(credentials, { visible: true });
    assert.equal(
      await page.$eval(
        credentials,
        (node) =>
          node.value.startsWith("tauthi_") &&
          node.readOnly &&
          !document.documentElement.outerHTML.includes(node.value) &&
          !JSON.stringify(sessionStorage).includes(node.value) &&
          !JSON.stringify(localStorage).includes(node.value),
      ),
      true,
    );
    await page.click("#clear-invitation-credential");
    assert.equal(await page.$eval(credentials, (node) => node.value.length), 0);
    await page.click(policyToggle);
    await waitForPolicy(true, true);
    page.once("dialog", (dialog) => void dialog.accept());
    await page.click("#issue-invitation-credential");
    await page.waitForSelector(credentials, { visible: true });
    await page.type("#invitation-email", "private-draft@example.test");
    await page.click('[data-tenant="unnamed-browser"]');
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "unnamed-browser",
    );
    await waitForRecipient("Enter the recipient's email address.");
    assert.equal(await page.$eval(credentials, (node) => node.value.length), 0);
    await openPolicy();
    await waitForPolicy(false, false);
    assert.equal(
      await page.$eval("#invitation-email", (node) => node.value),
      "",
    );
    assert.equal(
      await page.$$eval("#invitation-list li", (nodes) => nodes.length),
      0,
    );
    await page.click(`[data-tenant="${invitationTenant}"]`);
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      invitationTenant,
    );
    await openPolicy();
    await waitForPolicy(true, true);
    assert.equal(await page.$eval(credentials, (node) => node.value.length), 0);
    await page.click(policyToggle);
    await waitForPolicy(false, true);
    page.once("dialog", (dialog) => void dialog.accept());
    await page.click("#revoke-invitation-credential");
    await waitForPolicy(false, false);
    await page.click('[data-section="configuration"]');
    assert.equal(
      await page.$eval("#configuration", (node) => node.hidden),
      false,
    );
    assert.equal(await page.$eval("#invitations", (node) => node.hidden), true);
    assert.deepEqual(errors, []);
  },
);

test(
  "browser Back restores the current palette from the back-forward cache",
  { timeout: 30000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t);
    const restoredKey = "fixture.palette.restored";
    const otherPageURL = process.env.TAUTH_CONSOLE_URL + "?palette-other-page";
    const openConsole = async () => {
      const page = await browser.newPage();
      await page.setRequestInterception(true);
      page.on("request", (request) => {
        if (request.url().startsWith("https://accounts.google.com/")) {
          void request.respond({
            status: 200,
            contentType: "text/javascript",
            body: googleScript,
          });
        } else if (request.url() === otherPageURL) {
          void request.respond({
            status: 200,
            contentType: "text/html",
            body: `<script>
              addEventListener("load", () => setTimeout(() => {
                localStorage.setItem("tauth.console.palette", "forest-dark");
                history.back();
              }));
            </script>`,
          });
        } else void request.continue();
      });
      await page.goto(process.env.TAUTH_CONSOLE_URL);
      await page.waitForSelector(
        'mpr-footer [data-mpr-theme-toggle="control"]',
      );
      return page;
    };
    // The observer never navigates, so it keeps its DevTools session while the
    // restored page reports through localStorage.
    const observer = await openConsole();
    const page = await openConsole();
    await page.evaluate(
      (restoredKey, otherPageURL) => {
        const root = document.documentElement;
        if (root.dataset.tauthPalette !== "default") {
          throw new Error("The console must open with the default palette");
        }
        window.addEventListener("pageshow", (event) => {
          const report = () => {
            if (root.dataset.tauthPalette !== "forest") {
              setTimeout(report, 20);
              return;
            }
            localStorage.setItem(
              restoredKey,
              JSON.stringify({
                fromCache: event.persisted,
                theme: root.dataset.mprTheme,
                picker: document.querySelector(
                  'mpr-footer [data-mpr-theme-toggle="control"]',
                ).dataset.squareMode,
              }),
            );
          };
          report();
        });
        setTimeout(() => location.assign(otherPageURL));
      },
      restoredKey,
      otherPageURL,
    );
    const restored = await observer.waitForFunction(
      (key) => localStorage.getItem(key),
      { polling: 50, timeout: 5000 },
      restoredKey,
    );
    assert.deepEqual(JSON.parse(await restored.jsonValue()), {
      fromCache: true,
      theme: "dark",
      picker: "forest-dark",
    });
  },
);

test(
  "owner workspace uses the real management service",
  { timeout: 60000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    t.after(async () => {
      if (errors.length) console.error(errors.join("\n"));
    });
    page.on("console", (message) => {
      if (message.type() === "error") console.error(message.text());
    });
    await page.evaluateOnNewDocument(() => {
      if (location.protocol !== "https:") return;
      Object.defineProperty(navigator, "clipboard", {
        value: {
          writeText: async (text) => {
            window.copiedTenantID = text;
          },
        },
      });
      if (!sessionStorage.getItem("fixture.palette.seeded")) {
        sessionStorage.setItem("fixture.palette.seeded", "true");
        localStorage.setItem("mpr-ui:theme", "forest-dark");
        localStorage.setItem("tauth.console.palette", "default-dark");
      }
      window.paletteWrites = [];
      const setItem = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) {
        window.paletteWrites.push({ key, value });
        return setItem.call(this, key, value);
      };

      document.addEventListener("mpr-ui:auth:error", (e) =>
        console.error(JSON.stringify(e.detail)),
      );
    });
    await page.setRequestInterception(true);
    let holdNextRename = false,
      heldRename = null;
    page.on("request", (request) => {
      if (holdNextRename && request.method() === "PATCH") {
        holdNextRename = false;
        heldRename = request;
        return;
      }
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else void request.continue();
    });
    for (const destination of [
      {
        fragment: "app=z-fixture-app",
        app: "z-fixture-app",
        tenant: "another-app-browser",
        section: "configuration",
      },
      {
        fragment: "tenant=unnamed-browser&section=integration",
        app: "fixture-app",
        tenant: "unnamed-browser",
        section: "integration",
      },
    ]) {
      await page.goto(
        process.env.TAUTH_CONSOLE_URL + "#" + destination.fragment,
      );
      await page.waitForSelector("#fixture-google-login", { visible: true });
      assert.equal(await page.$eval("#notice", (node) => node.hidden), true);
      const introduction = await page.$eval(
        "#signed-out",
        (node) => node.textContent,
      );
      for (const method of ["email", "Google", "Apple", "GitHub"]) {
        assert.match(introduction, new RegExp(method, "i"));
      }
      assert.equal(
        await page.evaluate(() => location.hash),
        "#" + destination.fragment,
      );
      await page.locator("#console-header #fixture-google-login").click();
      await page.waitForFunction(
        (id) => document.getElementById("tenant-id").textContent === id,
        {},
        destination.tenant,
      );
      assert.equal(
        await page.$eval(
          '[data-app][aria-expanded="true"]',
          (node) => node.dataset.app,
        ),
        destination.app,
      );
      assert.equal(
        await page.$eval(
          '[data-section][aria-current="page"]',
          (node) => node.dataset.section,
        ),
        "configuration",
      );
      assert.equal(
        await page.$eval("#integration-settings", (node) => node.open),
        destination.section === "integration",
      );
      assert.equal(await page.$("[data-section=integration]"), null);
      await page.click("#copy-tenant-id");
      await page.waitForFunction(
        () => document.getElementById("tenant-id-status").textContent !== "",
      );
      assert.equal(
        await page.$eval("#tenant-id-status", (node) => node.textContent),
        "Copied tenant ID.",
      );
      assert.equal(
        await page.evaluate(() => window.copiedTenantID),
        destination.tenant,
      );
      await page.click('[data-section="invitations"]');
      assert.equal(
        await page.$eval("#tenant-id", (node) => node.textContent),
        destination.tenant,
      );
      assert.equal(
        await page.$eval("#integration-settings", (node) => node.open),
        false,
      );
      await page.evaluate(() => logout());
      await page.waitForSelector("#signed-out:not([hidden])");
      assert.equal(await page.evaluate(() => location.hash), "");
      await page.goto("about:blank");
    }
    await page.goto(process.env.TAUTH_CONSOLE_URL);
    assert.equal(await page.title(), "TAuth · Tenant workspace");
    await page.waitForSelector("#console-header #fixture-google-login", {
      visible: true,
      timeout: 10000,
    });
    const palettes = [
      { mode: "default-light", theme: "light", palette: "default" },
      { mode: "sunrise-light", theme: "light", palette: "sunrise" },
      { mode: "default-dark", theme: "dark", palette: "default" },
      { mode: "forest-dark", theme: "dark", palette: "forest" },
    ];
    async function assertPalette(palette) {
      assert.deepEqual(
        await page.evaluate(() => ({
          active: MPRUI.getThemeMode(),
          theme: document.documentElement.dataset.mprTheme,
          palette: document.documentElement.dataset.tauthPalette,
          picker: document.querySelector(
            'mpr-footer [data-mpr-theme-toggle="control"]',
          ).dataset.squareMode,
          saved: localStorage.getItem("tauth.console.palette"),
          catalog: MPRUI.configureTheme({}).modes.map((mode) => mode.value),
        })),
        {
          catalog: palettes.map((mode) => mode.mode),
          active: palette.mode,
          theme: palette.theme,
          palette: palette.palette,
          picker: palette.mode,
          saved: palette.mode,
        },
      );
    }
    await page.focus('mpr-footer [data-mpr-theme-toggle="control"]');
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    await page.keyboard.press("ArrowRight");
    await assertPalette(palettes[1]);
    await page.$eval("#console-header", (header) =>
      header.setAttribute("brand-label", "Updated"),
    );
    await assertPalette(palettes[1]);
    await page.focus('mpr-footer [data-mpr-theme-toggle="control"]');
    await page.keyboard.press("ArrowRight");
    await assertPalette(palettes[2]);
    const paletteColors = [];
    const paletteControl = 'mpr-footer [data-mpr-theme-toggle="control"]';
    for (const [index, palette] of palettes.entries()) {
      await page.evaluate(() => {
        window.paletteWrites = [];
      });
      const quad = await page.$(
        `mpr-footer [data-mpr-theme-toggle="quad"][data-quad-index="${index}"]`,
      );
      const bounds = await quad.boundingBox();
      await page.mouse.click(
        bounds.x + bounds.width / 2,
        bounds.y + bounds.height / 2,
      );
      assert.equal(
        await page.$eval(paletteControl, (node) => node.dataset.squareMode),
        palette.mode,
        `Quadrant ${index} must select ${palette.mode}`,
      );
      assert.deepEqual(
        await page.evaluate(() => ({
          theme: document.documentElement.dataset.mprTheme,
          palette: document.documentElement.dataset.tauthPalette,
        })),
        { theme: palette.theme, palette: palette.palette },
      );
      await assertPalette(palette);
      await page.$eval("#console-header", (header) =>
        header.setAttribute("brand-label", "Palette update"),
      );
      await assertPalette(palette);
      assert.equal(
        await page.evaluate(() => localStorage.getItem("mpr-ui:theme")),
        "forest-dark",
      );
      assert.deepEqual(
        await page.evaluate(() =>
          window.paletteWrites.map((entry) => entry.key),
        ),
        ["tauth.console.palette"],
      );
      await page.reload();
      await page.waitForSelector(paletteControl);
      await assertPalette(palette);
      paletteColors.push(
        await page.evaluate(() => ({
          page: getComputedStyle(document.documentElement).backgroundColor,
          header: getComputedStyle(
            document.querySelector("#console-header header"),
          ).backgroundColor,
          footer: getComputedStyle(document.querySelector("footer.mpr-footer"))
            .backgroundColor,
        })),
      );
    }
    assert.equal(new Set(paletteColors.map((colors) => colors.page)).size, 4);
    assert.equal(new Set(paletteColors.map((colors) => colors.header)).size, 4);
    assert.equal(new Set(paletteColors.map((colors) => colors.footer)).size, 4);
    const otherPage = await browser.newPage();
    await otherPage.setRequestInterception(true);
    otherPage.on("request", (request) => {
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else void request.continue();
    });
    await otherPage.goto(process.env.TAUTH_CONSOLE_URL);
    await otherPage.waitForSelector(paletteControl);
    await page.focus(paletteControl);
    await page.keyboard.press("ArrowLeft");
    await assertPalette(palettes[2]);
    await page.evaluate(() => {
      window.paletteWrites = [];
    });
    await otherPage.evaluate(() => MPRUI.setThemeMode("forest-dark"));
    await page.waitForFunction(() => MPRUI.getThemeMode() === "forest-dark", {
      polling: 50,
      timeout: 3000,
    });
    await assertPalette(palettes[3]);
    assert.deepEqual(await page.evaluate(() => window.paletteWrites), []);
    await otherPage.focus(paletteControl);
    await otherPage.keyboard.press("ArrowRight");
    await page.waitForFunction(
      () =>
        document.documentElement.dataset.mprTheme === "light" &&
        document.documentElement.dataset.tauthPalette === "default",
      { timeout: 3000 },
    );
    assert.equal(
      await page.$eval(paletteControl, (node) => node.dataset.squareMode),
      "default-light",
    );
    for (const event of ["focus", "pageshow", "visibilitychange"]) {
      await page.bringToFront();
      await page.evaluate((event) => {
        localStorage.setItem("tauth.console.palette", "forest-dark");
        window.paletteWrites = [];
        const target = event === "visibilitychange" ? document : window;
        target.dispatchEvent(new Event(event));
      }, event);
      await page.waitForFunction(
        () => document.documentElement.dataset.tauthPalette === "forest",
        { timeout: 3000 },
      );
      assert.deepEqual(await page.evaluate(() => window.paletteWrites), []);
      await assertPalette(palettes[3]);
      await page.focus(paletteControl);
      await page.keyboard.press("ArrowLeft");
      assert.equal(
        await page.evaluate(() =>
          localStorage.getItem("tauth.console.palette"),
        ),
        "default-dark",
      );
    }
    await page.evaluate(() => {
      localStorage.setItem("tauth.console.palette", "forest-dark");
      const getItem = Storage.prototype.getItem;
      let reads = 0;
      window.restorePaletteReads = () => {
        Storage.prototype.getItem = getItem;
      };
      Storage.prototype.getItem = function (key) {
        if (key === "tauth.console.palette" && ++reads > 1) {
          throw new DOMException(
            "Fixture palette read failure",
            "SecurityError",
          );
        }
        return getItem.call(this, key);
      };
      window.dispatchEvent(new Event("focus"));
    });
    await page.waitForFunction(() =>
      document
        .querySelector("#notice")
        .textContent.includes("Color palette could not be synchronized"),
    );
    assert.equal(
      await page.evaluate(() => MPRUI.getThemeMode()),
      "default-dark",
    );
    await page.evaluate(() => {
      window.restorePaletteReads();
      window.dispatchEvent(new Event("focus"));
    });
    await page.waitForFunction(() => MPRUI.getThemeMode() === "forest-dark", {
      polling: 50,
      timeout: 3000,
    });
    await assertPalette(palettes[3]);
    for (const clearAll of [false, true]) {
      await otherPage.evaluate((clearAll) => {
        if (clearAll) localStorage.clear();
        else localStorage.removeItem("tauth.console.palette");
      }, clearAll);
      await page.waitForFunction(
        () =>
          document.documentElement.dataset.mprTheme === "dark" &&
          document.documentElement.dataset.tauthPalette === "default",
        { timeout: 3000 },
      );
      assert.equal(
        await page.evaluate(() =>
          localStorage.getItem("tauth.console.palette"),
        ),
        null,
        "Synchronizing a removed palette must not write it back",
      );
      await page.focus(paletteControl);
      await page.keyboard.press("ArrowRight");
    }
    await otherPage.close();
    await page.goto(process.env.TAUTH_CONSOLE_URL + "?palette-navigation");
    await page.goBack();
    await page.waitForSelector(paletteControl);
    await page.focus(paletteControl);
    await page.keyboard.press("ArrowRight");
    assert.equal(
      await page.$eval(paletteControl, (node) => node.dataset.squareMode),
      "default-light",
    );
    await page.reload();
    await page.waitForSelector(paletteControl);
    assert.equal(
      await page.$eval(paletteControl, (node) => node.dataset.squareMode),
      "default-light",
    );
    await page.evaluate(() => {
      const store = Storage.prototype.setItem;
      Storage.prototype.setItem = function (key, value) {
        if (key === "tauth.console.palette") {
          throw new DOMException(
            "Fixture storage failure",
            "QuotaExceededError",
          );
        }
        store.call(this, key, value);
      };
    });
    await page.focus(paletteControl);
    await page.keyboard.press("ArrowRight");
    assert.equal(
      await page.$eval(paletteControl, (node) => node.dataset.squareMode),
      "default-light",
    );
    await assertPalette(palettes[0]);
    assert.match(
      await page.$eval("#notice", (node) => node.textContent),
      /Color palette could not be stored/,
    );
    await page.reload();
    await page.waitForSelector(paletteControl);
    assert.equal(
      await page.$eval(paletteControl, (node) => node.dataset.squareMode),
      "default-light",
    );
    await page.focus(paletteControl);
    for (const palette of [...palettes.slice(1), palettes[0]]) {
      await page.keyboard.press("ArrowRight");
      await assertPalette(palette);
      await page.reload();
      await page.waitForSelector(paletteControl);
      await assertPalette(palette);
      await page.focus(paletteControl);
    }
    await page.keyboard.press("ArrowLeft");
    await page.keyboard.press("ArrowLeft");
    assert.equal(
      await page.$eval(paletteControl, (node) => node.dataset.squareMode),
      "default-dark",
    );
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.screenshot({ path: "/tmp/tauth-console-login.png" });
    const disposalPage = await browser.newPage();
    await disposalPage.setRequestInterception(true);
    disposalPage.on("request", (request) => {
      if (request.isNavigationRequest()) {
        void request.respond({
          status: 200,
          contentType: "text/html",
          body: `<mpr-footer></mpr-footer><script type="module">import {initializePalette} from './palette.js'; window.disposalErrors=[]; window.disposePalette=initializePalette(document.querySelector('mpr-footer'),error=>window.disposalErrors.push(error.message)); window.paletteReady=true;</script>`,
        });
      } else void request.continue();
    });
    await disposalPage.goto(
      process.env.TAUTH_CONSOLE_URL + "?palette-disposal",
    );
    await disposalPage.waitForFunction(() => window.paletteReady === true);
    const disposalResult = await disposalPage.evaluate(async () => {
      const footer = document.querySelector("mpr-footer");
      const initial = footer.getAttribute("theme-config");
      window.dispatchEvent(new Event("focus"));
      window.disposePalette();
      localStorage.setItem("tauth.console.palette", "forest-dark");
      customElements.define("mpr-footer", class extends HTMLElement {});
      await Promise.resolve();
      return {
        unchanged: footer.getAttribute("theme-config") === initial,
        errors: window.disposalErrors,
      };
    });
    assert.deepEqual(disposalResult, { unchanged: true, errors: [] });
    await disposalPage.close();
    await page.locator("#console-header #fixture-google-login").click();

    await page.waitForSelector("#workspace:not([hidden])", { timeout: 10000 });
    await page.waitForSelector(
      '[data-app="fixture-app"][aria-expanded="true"]',
    );
    assert.deepEqual(
      await page.$$eval("[data-app]", (nodes) =>
        nodes.map((node) => ({
          name: node.querySelector(".app-name").textContent,
          count: node.querySelector(".tenant-count").textContent,
        })),
      ),
      [
        { name: "Fixture app", count: "2" },
        { name: "Other App", count: "1" },
      ],
    );
    await page.click('[data-app="z-fixture-app"]');
    await page.waitForSelector('[data-tenant="another-app-browser"]');
    await page.click('[data-app="fixture-app"]');
    await page.waitForSelector('[data-tenant="imported-browser"]');
    const dimensions = await page.evaluate(() => ({
      width: document.querySelector("main").getBoundingClientRect().width,
      row: document.querySelector("[data-app]").getBoundingClientRect().height,
      control: document.querySelector("#create-app").getBoundingClientRect()
        .height,
    }));
    assert.ok(dimensions.width <= 1180);
    assert.ok(dimensions.row <= 36);
    assert.ok(dimensions.control <= 34);
    assert.equal(
      await page.$eval("#authentication-toggle", (node) => node.tagName),
      "BUTTON",
    );
    assert.equal(await page.$(".tenant-actions"), null);
    assert.equal(
      await page.$eval("#rename", (node) => node.getAttribute("aria-label")),
      "Rename tenant",
    );
    assert.equal(
      await page.$eval("#rename-app", (node) =>
        node.getAttribute("aria-label"),
      ),
      "Rename App",
    );
    assert.equal(
      await page.$$eval("#console-header a", (nodes) =>
        nodes.some((node) => node.textContent === "Documentation"),
      ),
      false,
    );
    assert.equal(
      await page.$$eval("mpr-footer a", (nodes) =>
        nodes.some((node) => node.textContent === "Documentation"),
      ),
      true,
    );
    assert.deepEqual(
      await page.$$eval("#sections button", (nodes) =>
        nodes.map((node) => node.textContent),
      ),
      ["Configuration", "Invitations"],
    );
    assert.equal(
      await page.$eval("#session-settings", (node) => node.open),
      false,
    );
    await page.focus("#session-settings summary");
    await page.keyboard.press("Enter");
    await page.waitForSelector("#session-ttl", { visible: true });
    await page.keyboard.press("Enter");
    assert.equal(
      await page.$eval("#session-settings", (node) => node.open),
      false,
    );

    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "Imported application",
    );
    assert.equal(await page.$eval("#notice", (node) => node.textContent), "");
    assert.equal(await page.$eval("#notice", (node) => node.hidden), true);
    assert.equal(
      await page.$eval("#tenant-state", (node) => node.textContent),
      "Authentication unavailable",
    );
    assert.equal(
      await page.$eval(
        "#authentication-toggle",
        (node) => getComputedStyle(node).borderTopWidth,
      ),
      "1px",
    );
    assert.match(
      await page.$eval("#next-step", (node) => node.textContent),
      /no active configuration/,
    );
    assert.doesNotMatch(
      await page.$eval("#next-step", (node) => node.textContent),
      /Complete the application settings/,
    );
    await page.screenshot({ path: "/tmp/tauth-authentication-status.png" });
    await page.click("#rename-app");
    assert.equal(await page.$("dialog[open]"), null);
    await page.waitForSelector("#edited-name", { visible: true });
    assert.equal(await page.$("#save-status"), null);
    assert.equal(await page.$("#tenant-dialog[open] #new-environment"), null);
    assert.equal(
      await page.$eval(
        "#name-editor",
        (node) =>
          node.parentElement ===
          document.getElementById("selected-app-name").parentElement,
      ),
      true,
    );
    await page.screenshot({ path: "/tmp/tauth-i221-inline-name.png" });
    assert.equal(await page.$("#rename-environment"), null);
    assert.equal(
      await page.$eval("#edited-name", (node) =>
        node.getAttribute("aria-label"),
      ),
      "App name",
    );
    holdNextRename = true;
    const rejectedAppRename = page.waitForRequest(
      (request) =>
        request.method() === "PATCH" &&
        request.url().endsWith("/apps/fixture-app"),
    );
    await page.$eval("#edited-name", (node) => {
      node.value = "Rejected App";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await rejectedAppRename;
    await page.$eval("#edited-name", (node) => {
      node.value = "Renamed Fixture";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await respondWithError(heldRename, 422, "management.name_invalid");
    await page.waitForFunction(
      () =>
        document.getElementById("selected-app-name").textContent ===
        "Renamed Fixture",
    );
    assert.equal(
      await page.$eval(
        '[data-app="fixture-app"] .app-name',
        (node) => node.textContent,
      ),
      "Renamed Fixture",
    );
    assert.equal(
      await page.$eval("#tenant-name", (node) => node.textContent),
      "Imported application",
    );
    await page.keyboard.press("Escape");
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "rename-app",
    );
    await page.reload();
    await page.waitForFunction(
      () =>
        document.getElementById("selected-app-name").textContent ===
        "Renamed Fixture",
    );
    await page.click("#rename-app");
    await page.$eval("#edited-name", (node) => {
      node.value = "";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    // An empty name is not sent. Leaving the field restores the saved name.
    assert.equal(
      await page.$eval("#name-need", (node) => node.textContent),
      "Enter a name. The saved name stays.",
    );
    await page.keyboard.press("Escape");
    await page.waitForSelector("#name-editor", { hidden: true });
    assert.equal(await page.$("dialog[open]"), null);
    assert.equal(
      await page.$eval("#selected-app-name", (node) => node.textContent),
      "Renamed Fixture",
    );
    await page.click("#rename-app");
    await page.$eval("#edited-name", (node) => {
      node.value = "Fixture app";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForFunction(
      () =>
        document.getElementById("selected-app-name").textContent ===
        "Fixture app",
    );
    await page.keyboard.press("Escape");
    assert.equal(await page.$("#open-admin"), null);
    await page.waitForSelector('[data-mpr-user-action="admin"]');
    await page.click('[data-mpr-user="trigger"]');
    await page.waitForSelector('[data-mpr-user-action="admin"]', {
      visible: true,
    });
    assert.equal(await page.$eval("#admin-dialog", (node) => node.open), false);
    await page.screenshot({ path: "/tmp/tauth-avatar-menu.png" });
    await page.click('[data-mpr-user-action="admin"]');
    await page.waitForSelector("#admin-dialog[open]");
    await page.waitForFunction(() =>
      document
        .querySelector("#account-list")
        ?.textContent.includes("vtyemirov@gmail.com"),
    );
    assert.equal(
      await page.$eval("#accounts-status", (node) => node.textContent),
      "1 account",
    );
    await page.keyboard.press("Escape");
    assert.equal(await page.$eval("#admin-dialog", (node) => node.open), false);
    await page.waitForFunction(
      () =>
        document.querySelector('[data-mpr-user="trigger"]') ===
        document.activeElement,
    );
    assert.equal(
      await page.$$eval("button", (nodes) =>
        nodes.some((node) =>
          /^(save|refresh|reload)\b/i.test(node.textContent.trim()),
        ),
      ),
      false,
    );
    assert.deepEqual(
      await page.$$eval("[data-tenant]", (nodes) =>
        nodes.map((node) => node.textContent),
      ),
      ["Imported application", "unnamed-browser"],
    );
    await page.click('[data-tenant="unnamed-browser"]');
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "unnamed-browser",
    );
    assert.equal(
      await page.$eval("#tenant-id", (node) => node.textContent),
      "unnamed-browser",
    );
    await page.screenshot({ path: "/tmp/tauth-tenant-labels.png" });
    await page.click('[data-tenant="imported-browser"]');
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "Imported application",
    );
    // Activate the imported tenant without a customer API origin.
    await page.click("[data-section=configuration]");
    await page.$eval("#frontend-origins", (node) => {
      node.value = "http://localhost:9391";
    });
    await page.click("#local-development");
    await page.$eval("#configuration", (node) =>
      node.dispatchEvent(new Event("input", { bubbles: true })),
    );
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
          "Authentication active" &&
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false",
    );
    // An active imported tenant can export its key before API setup.
    await page.reload();
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "imported-browser",
    );
    await page.click("#integration-settings > summary");
    // Without a customer API origin, only the key export stays visible.
    await page.waitForFunction(
      () => document.getElementById("integration-status").textContent === "",
    );
    assert.equal(
      await page.$eval("#integration-status", (node) => node.checkVisibility()),
      false,
    );
    assert.equal(
      await page.$eval("#integration-ready", (node) => node.hidden),
      true,
    );
    assert.equal(
      await page.$eval("#export-session-key", (node) => node.checkVisibility()),
      true,
    );
    await page.screenshot({ path: "/tmp/tauth-key-export-no-api.png" });
    await page.click("#export-session-key");
    await page.waitForSelector("#reauth-google #fixture-google-login", {
      visible: true,
    });
    await page.click("#reauth-google #fixture-google-login");
    await page.waitForSelector("#export-key-panel:not([hidden])");
    assert.equal(
      await page.$eval("#export-key", (node) => node.textContent),
      Buffer.from("imported-browser-signing-key").toString("base64"),
    );
    await page.click("#dismiss-export");
    await page.waitForFunction(
      () => document.getElementById("export-key").textContent === "",
    );
    // The imported tenant uses the same settings and protected export UI.
    await page.click("[data-section=configuration]");
    await page.$eval("#frontend-origins", (node) => {
      node.value = "http://localhost:9391";
    });
    await page.type("#api-base", "https://localhost:9392");
    await page.$eval("#configuration", (node) =>
      node.dispatchEvent(new Event("input", { bubbles: true })),
    );
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
    );
    await page.click("[data-section=configuration]");
    assert.equal(
      await page.evaluate(async (api) => {
        const response = await fetch(
          api + "/api/management/tenants/imported-browser",
          { credentials: "include" },
        );
        return (await response.json()).active_revision;
      }, process.env.TAUTH_CONSOLE_API),
      3,
    );
    await page.click("#integration-settings > summary");
    await page.waitForSelector("#integration-ready:not([hidden])");
    assert.ok(
      (
        await page.$eval("#browser-example", (node) => node.textContent)
      ).includes("imported-browser"),
    );
    await page.click("#export-session-key");
    await page.waitForSelector("#reauth-google #fixture-google-login", {
      visible: true,
    });
    await page.click("#reauth-google #fixture-google-login");
    await page.waitForSelector("#export-key-panel:not([hidden])");
    assert.equal(
      await page.$eval("#export-key", (node) => node.textContent),
      Buffer.from("imported-browser-signing-key").toString("base64"),
    );
    await page.click("#dismiss-export");
    await page.click("[data-section=configuration]");
    assert.equal(
      await page.$eval(
        '[data-app][aria-expanded="true"]',
        (node) => node.dataset.app,
      ),
      "fixture-app",
    );
    assert.deepEqual(errors, []);
  },
);

test(
  "owner workspace creates an App and tenant and isolates a second owner",
  { timeout: 60000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    t.after(async () => {
      if (errors.length) console.error(errors.join("\n"));
    });
    page.on("console", (message) => {
      if (message.type() === "error") console.error(message.text());
    });
    await page.setRequestInterception(true);
    let holdNextRead = false,
      heldRead = null,
      holdNextRename = false,
      heldRename = null,
      holdNextSave = false,
      failNextSave = false,
      heldSave = null;
    page.on("request", (request) => {
      if (
        holdNextRead &&
        request.method() === "GET" &&
        request.url().endsWith("/configuration")
      ) {
        holdNextRead = false;
        heldRead = request;
        return;
      }
      if (holdNextRename && request.method() === "PATCH") {
        holdNextRename = false;
        heldRename = request;
        return;
      }
      if (
        request.method() === "PUT" &&
        request.url().endsWith("/configuration")
      ) {
        if (failNextSave) {
          failNextSave = false;
          void request.abort("failed");
          return;
        }
        if (holdNextSave) {
          holdNextSave = false;
          heldSave = request;
          return;
        }
      }
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else void request.continue();
    });
    await page.goto(process.env.TAUTH_CONSOLE_URL);
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    await chooseApp(page, "fixture-app");
    await page.waitForSelector('[data-tenant="imported-browser"]');
    await page.click("#create-app");
    await page.type("#app-name", "Separate App");
    await page.click("#confirm-app");
    await page.waitForFunction(
      () =>
        document.querySelector('[data-app][aria-expanded="true"] .app-name')
          ?.textContent === "Separate App",
    );
    assert.equal(
      await page.$$eval("[data-tenant]", (nodes) => nodes.length),
      0,
    );
    assert.equal(
      await page.$eval("#tenant-detail", (node) => node.hidden),
      true,
    );
    await page.click("#rename-empty-app");
    await page.$eval("#edited-name", (node) => {
      node.value = "Separate renamed App";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.click("#empty-title");
    await page.waitForFunction(
      () =>
        document.getElementById("empty-app-name").textContent ===
        "Separate renamed App",
    );
    await page.waitForSelector("#name-editor", { hidden: true });
    await chooseApp(page, "fixture-app");
    await page.waitForSelector('[data-tenant="imported-browser"]');
    await page.click("[data-create]");
    // Create stays off, and the dialog names the next field to complete.
    const tenantNeed = () =>
      page.evaluate(() => {
        const need = document.getElementById("tenant-need");
        return {
          locked: document.getElementById("confirm-tenant").disabled,
          field: need.hidden ? "" : need.previousElementSibling.id,
          message: need.textContent,
        };
      });
    assert.deepEqual(await tenantNeed(), {
      locked: true,
      field: "new-name",
      message: "Enter a name.",
    });
    await page.type("#new-name", "Browser application");
    await page.type("#new-environment", "Web testing");
    assert.deepEqual(await tenantNeed(), {
      locked: true,
      field: "new-origin",
      message: "Enter the application origin.",
    });
    // A pasted trailing slash does not block the dialog.
    await page.type("#new-origin", "http://localhost:9491/");
    assert.deepEqual(await tenantNeed(), {
      locked: true,
      field: "new-google-client",
      message:
        "Enter the Google OAuth client ID. It ends with .apps.googleusercontent.com.",
    });
    await page.type(
      "#new-google-client",
      "browser-app-client.apps.googleusercontent.com",
    );
    await page.screenshot({ path: "/tmp/tauth-three-field-create.png" });
    assert.deepEqual(await tenantNeed(), {
      locked: false,
      field: "",
      message: "",
    });
    await page.click("#confirm-tenant");
    await page
      .waitForFunction(
        () =>
          document.getElementById("tenant-name").textContent ===
          "Browser application",
        { timeout: 5000 },
      )
      .catch(async () => {
        throw new Error(
          await page.$eval("#notice", (node) => node.textContent),
        );
      });
    const tenantID = await page.$eval("#tenant-id", (node) => node.textContent);
    assert.equal(
      await page.$eval("#tenant-environment", (node) => node.textContent),
      "Web testing",
    );
    assert.equal(
      await page.$eval(`[data-tenant="${tenantID}"]`, (node) =>
        node.getAttribute("aria-label"),
      ),
      "Tenant Browser application, Web testing",
    );
    assert.ok(await page.$('[data-app][aria-expanded="true"] .app-icon'));
    assert.ok(await page.$(`[data-tenant="${tenantID}"] .tenant-icon`));
    assert.equal(
      await page.$eval("#tenant-state", (node) => node.textContent),
      "Authentication active",
    );
    assert.equal(await page.$("#activate"), null);
    await page.click("[data-section=configuration]");
    assert.equal(
      await page.$eval("#frontend-origins", (node) => node.value),
      "http://localhost:9491",
    );
    await page.type("#api-base", "https://localhost:9492");
    await page.screenshot({
      path: "/tmp/tauth-console-workspace.png",
      fullPage: true,
    });
    await page.$eval("#configuration", (node) =>
      node.dispatchEvent(new Event("input", { bubbles: true })),
    );

    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
      { timeout: 5000 },
    );
    await page.click("[data-section=configuration]");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    await page.reload();
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );
    assert.equal(
      await page.$eval("#tenant-state", (node) => node.textContent),
      "Authentication active",
    );
    await page.click("[data-section=configuration]");
    holdNextSave = true;
    const waitingSave = page.waitForRequest(
      (request) =>
        request.method() === "PUT" && request.url().endsWith("/configuration"),
    );
    await page.$eval("#session-ttl", (node) => {
      node.value = "20";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await waitingSave;
    await page.$eval("#session-ttl", (node) => {
      node.value = "25";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await heldSave.continue();
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
      { timeout: 10000 },
    );
    assert.equal(await page.$eval("#session-ttl", (node) => node.value), "25");
    failNextSave = true;
    await page.$eval("#session-ttl", (node) => {
      node.value = "15";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForFunction(
      () => document.querySelector("#field-error").textContent !== "",
    );
    assert.equal(await page.$eval("#session-ttl", (node) => node.value), "15");
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
      { timeout: 10000 },
    );
    // A late rejection must not strand the edit that replaced the rejected one.
    holdNextSave = true;
    const rejectedSave = page.waitForRequest(
      (request) =>
        request.method() === "PUT" && request.url().endsWith("/configuration"),
    );
    await page.$eval("#session-ttl", (node) => {
      node.value = "17";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await rejectedSave;
    await page.$eval("#session-ttl", (node) => {
      node.value = "18";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await respondWithError(heldSave, 422, "management.session_ttl_invalid");
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
      { timeout: 10000 },
    );
    assert.equal(await page.$eval("#session-ttl", (node) => node.value), "18");
    holdNextSave = true;
    const limitedSave = page.waitForRequest(
      (request) =>
        request.method() === "PUT" && request.url().endsWith("/configuration"),
    );
    await page.$eval("#session-ttl", (node) => {
      node.value = "19";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await limitedSave;
    await respondWithError(heldSave, 429, "management.rate_limited");
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
      { timeout: 10000 },
    );
    assert.equal(await page.$eval("#session-ttl", (node) => node.value), "19");
    // A rejection adds its message to the field's help, and the next edit removes it.
    const fieldState = (field) =>
      page.$eval(`#${field}`, (node) => [
        node.getAttribute("aria-invalid"),
        node.getAttribute("aria-describedby"),
      ]);
    holdNextSave = true;
    const refusedSave = page.waitForRequest(
      (request) =>
        request.method() === "PUT" && request.url().endsWith("/configuration"),
    );
    await page.$eval("#session-ttl", (node) => {
      node.value = "21";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await refusedSave;
    await respondWithError(heldSave, 422, "management.session_ttl_invalid");
    await page.waitForFunction(
      () => document.getElementById("field-error").textContent !== "",
    );
    assert.deepEqual(await fieldState("session-ttl"), [
      "true",
      "session-help field-error",
    ]);
    await page.$eval("#session-ttl", (node) => {
      node.value = "19";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    assert.deepEqual(await fieldState("session-ttl"), [null, "session-help"]);
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
        "false",
    );
    // A value that TAuth cannot accept is not sent. The field says what it needs.
    let configurationSaves = 0;
    const countSaves = (request) => {
      if (
        request.method() === "PUT" &&
        request.url().endsWith("/configuration")
      )
        configurationSaves++;
    };
    page.on("request", countSaves);
    const waitForNeed = (field, message) =>
      page.waitForFunction(
        (id, expected) => {
          const need = document.getElementById("configuration-need");
          const target = document.getElementById(id);
          return (
            !need.hidden &&
            need.previousElementSibling === target &&
            need.textContent === expected &&
            target.getAttribute("aria-invalid") === "true" &&
            target.getAttribute("aria-describedby").includes(need.id)
          );
        },
        {},
        field,
        message,
      );
    const enter = (field, value) =>
      page.$eval(
        `#${field}`,
        (node, next) => {
          node.value = next;
          node.dispatchEvent(new Event("input", { bubbles: true }));
        },
        value,
      );
    for (const value of ["120", "0.5", ""]) {
      await enter("session-ttl", value);
      await waitForNeed("session-ttl", "Enter 1 to 60 minutes.");
      assert.equal(
        await page.$eval("#session-ttl", (node) => node.value),
        value,
      );
    }
    await enter("session-ttl", "19");
    for (const [field, value, message] of [
      [
        "refresh-ttl",
        "0.1",
        "Enter a time that is not shorter than the session lifetime.",
      ],
      ["refresh-ttl", "2161", "Enter up to 2160 hours."],
    ]) {
      await enter(field, value);
      await waitForNeed(field, message);
    }
    await enter("refresh-ttl", "720");
    for (const [value, message] of [
      [
        "customer-api.example.com",
        "Enter a complete origin, such as https://app.example.com.",
      ],
      [
        "http://customer-api.example.com",
        "Use an HTTPS origin with a public host name, such as https://app.example.com.",
      ],
      [
        "http://localhost:9492",
        "Use an HTTPS origin. TAuth requires HTTPS for the customer API.",
      ],
      [
        "https://customer-api.example.com/v1",
        "Enter the origin only, such as https://app.example.com, without a path.",
      ],
    ]) {
      await enter("api-base", value);
      await waitForNeed("api-base", message);
    }
    await enter("api-base", "https://localhost:9492");
    // Local development stays on while a saved origin needs it.
    assert.deepEqual(
      await page.evaluate(() => [
        document.getElementById("local-development").matches(":disabled"),
        document.getElementById("local-development-help").textContent,
      ]),
      [true, "Replace the localhost origins before you turn this off."],
    );
    // Leaving the tenant opens the field that keeps the edit from saving.
    await enter("session-ttl", "120");
    await waitForNeed("session-ttl", "Enter 1 to 60 minutes.");
    await page.$eval("#session-settings", (node) => {
      node.open = false;
    });
    await clickTenant(page, "imported-browser");
    await page.waitForFunction(
      () =>
        document.getElementById("session-settings").open &&
        document.activeElement.id === "session-ttl",
    );
    assert.equal(
      await page.$eval("#tenant-id", (node) => node.textContent),
      tenantID,
    );
    assert.equal(configurationSaves, 0);
    assert.equal(
      await page.$eval("#field-error", (node) => node.textContent),
      "",
    );
    page.off("request", countSaves);
    await page.click("#session-settings summary");
    await page.$eval("#session-ttl", (node) => (node.value = "15"));
    const concurrentStatus = await page.evaluate(
      async ({ api, id }) => {
        const path = api + "/api/management/tenants/" + id + "/configuration";
        const response = await fetch(path, { credentials: "include" });
        const current = await response.json();
        const body = {
          google_web_client_id: "concurrent-client",
          frontend_origins: current.frontend_origins,
          api_base_url: current.api_base_url,
          local_development: current.local_development,
          session_ttl: current.session_ttl,
          refresh_ttl: current.refresh_ttl,
        };
        return (
          await fetch(path, {
            method: "PUT",
            credentials: "include",
            headers: {
              "Content-Type": "application/json",
              "X-TAuth-CSRF": "1",
              "If-Match": response.headers.get("ETag"),
            },
            body: JSON.stringify(body),
          })
        ).status;
      },
      { api: process.env.TAUTH_CONSOLE_API, id: tenantID },
    );
    assert.equal(concurrentStatus, 200);
    // A lifetime-only edit preserves the client ID accepted from another session.
    await page.$eval("#session-ttl", (node) => {
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
    );
    assert.equal(
      await page.$eval("#google-client", (node) => node.value),
      "concurrent-client",
    );

    holdNextRead = true;
    const waitingRead = page.waitForRequest(
      (request) =>
        request.method() === "GET" && request.url().endsWith("/configuration"),
    );
    await page.$eval("#google-client", (node) => {
      node.value = "my-unsaved-client";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await waitingRead;
    const competingStatus = await page.evaluate(
      async ({ api, id }) => {
        const path = api + "/api/management/tenants/" + id + "/configuration";
        const response = await fetch(path, { credentials: "include" });
        const current = await response.json();
        const body = {
          google_web_client_id: "another-session-client",
          frontend_origins: current.frontend_origins,
          api_base_url: current.api_base_url,
          local_development: current.local_development,
          session_ttl: current.session_ttl,
          refresh_ttl: current.refresh_ttl,
        };
        return (
          await fetch(path, {
            method: "PUT",
            credentials: "include",
            headers: {
              "Content-Type": "application/json",
              "X-TAuth-CSRF": "1",
              "If-Match": response.headers.get("ETag"),
            },
            body: JSON.stringify(body),
          })
        ).status;
      },
      { api: process.env.TAUTH_CONSOLE_API, id: tenantID },
    );
    assert.equal(competingStatus, 200);
    await page.$eval("#google-client", (node) => {
      node.value = "my-newer-client";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await heldRead.continue();
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
      { timeout: 10000 },
    );
    assert.equal(
      await page.$eval("#google-client", (node) => node.value),
      "my-newer-client",
    );
    assert.equal(await page.$eval("#session-ttl", (node) => node.value), "15");
    // Return the client to the value used by the later customer integration.
    await page.$eval("#google-client", (node) => {
      node.value = "concurrent-client";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
    );
    await page.setViewport({ width: 861, height: 989 });
    await page.click('[data-section="configuration"]');
    const applicationRow = await page.$$eval(
      ".application-fields > div",
      (nodes) => nodes.map((node) => node.getBoundingClientRect().top),
    );
    assert.equal(new Set(applicationRow).size, 1);
    const formHeight = await page.$eval(
      "#configuration",
      (node) => node.getBoundingClientRect().height,
    );
    assert.ok(formHeight < 550);
    await page.setViewport({ width: 390, height: 844 });
    const mobileApplicationRows = await page.$$eval(
      ".application-fields > div",
      (nodes) => nodes.map((node) => node.getBoundingClientRect().top),
    );
    assert.equal(new Set(mobileApplicationRows).size, 3);
    await page.click('[data-mpr-user="trigger"]');
    await page.click('[data-mpr-user-action="admin"]');
    await page.waitForSelector("#admin-dialog[open]");
    assert.equal(
      await page.$eval(
        "#admin-dialog",
        (node) => node.getBoundingClientRect().right <= innerWidth,
      ),
      true,
    );
    await page.click("#admin-dialog [data-close]");
    await page.waitForFunction(
      () =>
        document.querySelector('[data-mpr-user="trigger"]') ===
        document.activeElement,
    );
    await page.click(`[data-tenant="${"unnamed-browser"}"]`);
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "unnamed-browser",
    );

    assert.equal(
      await page.evaluate(
        () => document.documentElement.scrollWidth <= innerWidth,
      ),
      true,
    );
    await page.click(`[data-tenant="${"imported-browser"}"]`);
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "Imported application",
    );
    await page.click(`[data-tenant="${tenantID}"]`);
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "Browser application",
    );
    // Delay a real response at the fetch boundary, then switch tenants.
    await page.evaluate(() => {
      const original = window.fetch;
      window.fixtureOriginalFetch = original;
      window.fetch = async (...args) => {
        const response = await original(...args);
        if (String(args[0]).endsWith("/imported-browser/configuration")) {
          window.fixtureHeld = true;
          await new Promise((resolve) => (window.fixtureRelease = resolve));
        }
        return response;
      };
    });
    await page.click(`[data-tenant="${"imported-browser"}"]`);
    await page.waitForFunction(() => window.fixtureHeld === true);
    await page.click(`[data-tenant="${tenantID}"]`);
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );
    await page.evaluate(() => {
      window.fixtureRelease();
      window.fetch = window.fixtureOriginalFetch;
    });
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );
    await page.waitForSelector("#tenant-detail:not([hidden])");
    await page.click("[data-section=configuration]");
    await page.click("#rename");
    await page.focus("#edited-name");
    await page.keyboard.press("Escape");
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "rename",
    );
    await page.click("#rename");
    // A background update must preserve the inline input and untouched environment.
    const metadataStatus = await page.evaluate(
      async ({ api, id }) => {
        const path = api + "/api/management/tenants/" + id;
        const current = await fetch(path, { credentials: "include" });
        return (
          await fetch(path, {
            method: "PATCH",
            credentials: "include",
            headers: {
              "Content-Type": "application/json",
              "X-TAuth-CSRF": "1",
              "If-Match": current.headers.get("ETag"),
            },
            body: JSON.stringify({
              name: "Remote name",
              environment: "remote-environment",
            }),
          })
        ).status;
      },
      { api: process.env.TAUTH_CONSOLE_API, id: tenantID },
    );
    assert.equal(metadataStatus, 200);
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent === "Remote name",
    );
    await page.focus("#edited-name");
    await page.keyboard.press("End");
    holdNextRename = true;
    const waitingRename = page.waitForRequest(
      (request) => request.method() === "PATCH",
    );
    await page.keyboard.type(" renam");
    await waitingRename;
    await page.keyboard.type("ed");
    await page.keyboard.press("Escape");
    assert.deepEqual(Object.keys(JSON.parse(heldRename.postData())), ["name"]);
    await heldRename.continue();
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "Browser application renamed",
    );
    const renamed = await page.evaluate(
      async ({ api, id }) =>
        (
          await fetch(api + "/api/management/tenants/" + id, {
            credentials: "include",
          })
        ).json(),
      { api: process.env.TAUTH_CONSOLE_API, id: tenantID },
    );
    assert.equal(renamed.environment, "remote-environment");
    await page.click("#rename");
    holdNextRename = true;
    const rejectedRename = page.waitForRequest(
      (request) => request.method() === "PATCH",
    );
    await page.$eval("#edited-name", (node) => {
      node.value = "Rejected name";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await rejectedRename;
    await page.$eval("#edited-name", (node) => {
      node.value = "Browser application renamed";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await respondWithError(heldRename, 422, "management.name_invalid");
    await page.waitForFunction(
      () =>
        document.querySelector("#name-editor").getAttribute("aria-busy") ===
          "false" && document.querySelector("#name-error").textContent === "",
      { timeout: 10000 },
    );
    holdNextRename = true;
    const limitedRename = page.waitForRequest(
      (request) => request.method() === "PATCH",
    );
    await page.$eval("#edited-name", (node) => {
      node.value = "Browser application renamed again";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await limitedRename;
    await respondWithError(heldRename, 429, "management.rate_limited");
    await page.waitForFunction(
      () =>
        document.querySelector("#name-editor").getAttribute("aria-busy") ===
          "false" && document.querySelector("#name-error").textContent === "",
      { timeout: 10000 },
    );
    const savedMetadata = await page.evaluate(
      async ({ api, id }) =>
        (
          await fetch(api + "/api/management/tenants/" + id, {
            credentials: "include",
          })
        ).json(),
      { api: process.env.TAUTH_CONSOLE_API, id: tenantID },
    );
    assert.equal(savedMetadata.name, "Browser application renamed again");
    assert.equal(savedMetadata.environment, "remote-environment");
    await page.keyboard.press("Escape");
    await page.click("[data-section=configuration]");
    await page.$eval(
      "#frontend-origins",
      (node, value) => (node.value = value),
      process.env.TAUTH_CUSTOMER_FRONTEND,
    );
    await page.$eval(
      "#api-base",
      (node, value) => {
        node.value = value;
        // The new origins unlock the local development setting.
        node.dispatchEvent(new Event("input", { bubbles: true }));
      },
      process.env.TAUTH_CUSTOMER_API,
    );
    await page.click("#local-development");
    await page.$eval("#configuration", (node) =>
      node.dispatchEvent(new Event("input", { bubbles: true })),
    );
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
    );
    await page.click("[data-section=configuration]");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    await page.click("#integration-settings > summary");
    await page.waitForSelector("#integration-ready:not([hidden])");
    await page.click("#export-session-key");
    await page.waitForSelector("#reauth-google #fixture-google-login", {
      visible: true,
    });
    await page.click("#reauth-google #fixture-google-login");
    await page.waitForSelector("#export-key-panel:not([hidden])");
    const exportedKey = await page.$eval(
      "#export-key",
      (node) => node.textContent,
    );
    const publicHTML = await page.$eval(
      "#browser-example",
      (node) => node.textContent,
    );
    const backend = JSON.parse(
      await page.$eval("#backend-example", (node) => node.textContent),
    );
    assert.equal(publicHTML.includes(exportedKey), false);
    await operator("/__customer-config", {
      tenant_id: tenantID,
      session_cookie_name: backend.TAUTH_SESSION_COOKIE,
      session_key_base64: exportedKey,
      browser_html: publicHTML,
    });
    await page.click("#dismiss-export");
    await page.waitForFunction(
      () => document.getElementById("export-key").textContent === "",
    );
    assert.ok(exportedKey.length > 30);
    assert.ok(publicHTML.includes("https://tauth.mprlab.com/tauth.js"));
    const app = await browser.newPage();
    app.on("pageerror", (error) =>
      console.error("application error", error.message),
    );
    app.on("console", (message) => {
      if (message.type() === "error")
        console.error("application console", message.text());
    });
    await app.evaluateOnNewDocument(
      () => (window.fixtureSubject = "application-user"),
    );
    await app.setRequestInterception(true);
    app.on("request", (request) => {
      if (request.url().startsWith("https://accounts.google.com/"))
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      else if (request.url() === "https://tauth.mprlab.com/tauth.js")
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: fs.readFileSync(
            path.join(__dirname, "../web/tauth.js"),
            "utf8",
          ),
        });
      else void request.continue();
    });
    const refreshes = [];
    app.on("request", (request) => {
      if (request.url().endsWith("/auth/refresh"))
        refreshes.push(request.url());
    });
    await app.goto(process.env.TAUTH_CUSTOMER_FRONTEND);
    await app
      .waitForSelector("#fixture-google-login", {
        visible: true,
        timeout: 5000,
      })
      .catch(async () => {
        throw new Error("Application bootstrap failed: " + (await app.title()));
      });
    await app.click("#fixture-google-login");
    await app.waitForFunction(() => getCurrentUser() !== null);
    const protectedStatus = () =>
      app.evaluate(
        async (api) =>
          (await fetch(api + "/private", { credentials: "include" })).status,
        process.env.TAUTH_CUSTOMER_API,
      );
    assert.equal(await protectedStatus(), 200);
    const cookies = await app.cookies(process.env.TAUTH_CUSTOMER_API + "/auth");
    const session = cookies.find(
      (cookie) => cookie.name === backend.TAUTH_SESSION_COOKIE,
    );
    const refresh = cookies.find((cookie) => cookie.path === "/auth");
    assert.equal(session.domain, "api.customer.test");
    assert.equal(session.httpOnly, true);
    assert.equal(session.secure, true);
    assert.equal(refresh.domain, "api.customer.test");
    assert.equal(refresh.httpOnly, true);
    assert.equal(refresh.secure, true);
    assert.equal(
      cookies.some((cookie) => cookie.domain.startsWith(".")),
      false,
    );
    await operator("/__expire-session", {});
    const beforeRefresh = refreshes.length;
    assert.equal(
      await app.evaluate(
        async (api) => (await apiFetch(api + "/private")).status,
        process.env.TAUTH_CUSTOMER_API,
      ),
      200,
    );
    assert.ok(refreshes.length > beforeRefresh);
    await operator("/__restart", {});
    assert.equal(
      await app.evaluate(
        async ({ api, id }) =>
          (
            await fetch(api + "/auth/refresh", {
              method: "POST",
              credentials: "include",
              headers: { "X-TAuth-Tenant": id },
            })
          ).status,
        { api: process.env.TAUTH_CUSTOMER_API, id: tenantID },
      ),
      204,
    );
    assert.equal(await protectedStatus(), 200);
    const currentCookies = await app.cookies(process.env.TAUTH_CUSTOMER_API);
    const currentSession = currentCookies.find(
      (cookie) => cookie.name === backend.TAUTH_SESSION_COOKIE,
    );
    const header = Buffer.from(
      JSON.stringify({ alg: "HS256", typ: "JWT" }),
    ).toString("base64url");
    const claims = Buffer.from(
      JSON.stringify({
        iss: "tauth",
        sub: "other-user",
        tenant_id: "wrong-tenant",
        exp: Math.floor(Date.now() / 1000) + 300,
        iat: Math.floor(Date.now() / 1000),
      }),
    ).toString("base64url");
    const unsigned = header + "." + claims;
    const forged =
      unsigned +
      "." +
      crypto
        .createHmac("sha256", Buffer.from(exportedKey, "base64"))
        .update(unsigned)
        .digest("base64url");
    await app.setCookie({ ...currentSession, value: forged });
    assert.equal(await protectedStatus(), 403);
    await app.setCookie(currentSession);
    assert.equal(
      await operatorStatus(
        process.env.TAUTH_CUSTOMER_API.replace(
          "api.customer.test",
          "127.0.0.1",
        ) + "/private",
        { Origin: "https://denied.customer.test" },
      ),
      403,
    );
    assert.equal(
      await app.evaluate(
        (key) =>
          JSON.stringify({
            local: { ...localStorage },
            session: { ...sessionStorage },
            url: location.href,
          }).includes(key),
        exportedKey,
      ),
      false,
    );
    await app.click("#logout");
    await app.waitForFunction(() => getCurrentUser() === null);
    assert.equal(await protectedStatus(), 401);
    await app.close();
    await page.click("#run-setup-check");
    await page.waitForFunction(() =>
      document.getElementById("setup-result").textContent.includes("succeeded"),
    );
    const checkEvidence = await page.$eval(
      "#setup-result",
      (node) => node.textContent,
    );
    assert.ok(checkEvidence.includes("/auth/nonce: passed (200)"));
    await page.reload();
    await page.waitForFunction(() =>
      document.getElementById("setup-result").textContent.includes("succeeded"),
    );
    // Tenant selection closes the export and rejects a late Google callback.
    await page.click("#export-session-key");
    await page.waitForSelector("#reauth-google #fixture-google-login", {
      visible: true,
    });
    await page.evaluate(() => {
      window.fixtureLateCallback = google.accounts.id.config.callback;
    });
    await page.click("#reauth-google #fixture-google-login");
    await page.waitForSelector("#export-key-panel:not([hidden])");
    await page.evaluate(() => {
      location.hash = "tenant=imported-browser&section=integration";
    });
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "imported-browser",
    );
    assert.equal(
      await page.$eval("#export-key", (node) => node.textContent),
      "",
    );
    assert.equal(
      await page.$eval("#export-dialog", (node) => node.open),
      false,
    );
    await page.evaluate(() =>
      window.fixtureLateCallback({ credential: "stale" }),
    );
    assert.equal(
      await page.$eval("#export-key", (node) => node.textContent),
      "",
    );
    await page.evaluate((id) => {
      location.hash = "tenant=" + id + "&section=integration";
    }, tenantID);
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );
    await page.click("[data-section=configuration]");
    await page.click("#authentication-toggle");
    await page.keyboard.press("Escape");
    assert.equal(
      await page.$eval("#suspend-dialog", (node) => node.open),
      false,
    );
    await page.click("#authentication-toggle");
    await page.click("#confirm-suspend");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication suspended",
    );
    assert.match(
      await page.$eval("#next-step", (node) => node.textContent),
      /not accepting sign-ins/,
    );
    assert.equal(
      await page.$eval("#authentication-toggle", (node) =>
        node.getAttribute("aria-label"),
      ),
      "Resume authentication",
    );
    await page.click("#integration-settings > summary");
    assert.equal(
      await page.$eval("#export-session-key", (node) => node.checkVisibility()),
      false,
    );
    await page.click("[data-section=configuration]");
    await page.focus("#authentication-toggle");
    await page.keyboard.press("Enter");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    assert.equal(
      await page.$eval("#authentication-toggle", (node) =>
        node.getAttribute("aria-label"),
      ),
      "Pause authentication",
    );
    // Release the fixture origin before the second owner configures its customer app.
    await page.waitForSelector("#authentication-toggle:not([disabled])", {
      visible: true,
    });
    await page.$eval("#authentication-toggle", (node) =>
      node.scrollIntoView({ block: "start" }),
    );
    assert.ok(
      await page.$eval("#authentication-toggle", (node) => {
        const { x, y, width, height } = node.getBoundingClientRect();
        return node.contains(
          document.elementFromPoint(x + width / 2, y + height / 2),
        );
      }),
      "The sticky header must leave the scroll target clickable",
    );
    await page.click("#authentication-toggle");
    await page.waitForSelector("#suspend-dialog[open]");
    await page.click("#confirm-suspend");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication suspended",
    );
    await page.click("[data-mpr-user=trigger]");
    await Promise.all([
      page.waitForNavigation({ waitUntil: "domcontentloaded" }),
      page.click("[data-mpr-user=logout]"),
    ]);
    await page.waitForSelector("#signed-out:not([hidden])");
    await page.waitForFunction(
      () => document.getElementById("tenant-id").textContent === "",
    );
    assert.equal(await page.$eval("#new-name", (node) => node.value), "");
    await page.evaluate(() => (window.fixtureSubject = "second-owner"));
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    await page.waitForSelector("#empty:not([hidden])");
    assert.equal(
      await page.$$eval("[data-tenant]", (nodes) => nodes.length),
      0,
    );
    assert.equal(await page.$$eval("[data-app]", (nodes) => nodes.length), 0);
    await page.click("#create-app");
    await page.type("#app-name", "Second owner App");
    await page.click("#confirm-app");
    await page.waitForFunction(
      () =>
        document.querySelector('[data-app][aria-expanded="true"] .app-name')
          ?.textContent === "Second owner App",
    );
    await page.click("[data-create]");
    await page.type("#new-name", "Second owner application");
    await page.type("#new-origin", "http://localhost:9599");
    await page.type(
      "#new-google-client",
      "second-app-google.apps.googleusercontent.com",
    );
    await page.click("#confirm-tenant");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-name").textContent ===
        "Second owner application",
    );
    const otherID = await page.$eval("#tenant-id", (node) => node.textContent);
    assert.notEqual(otherID, tenantID);
    await page.click("[data-section=configuration]");
    assert.equal(await page.$('[data-mpr-user-action="admin"]'), null);
    await page.evaluate(() =>
      document.querySelector("mpr-user").dispatchEvent(
        new CustomEvent("mpr-user:menu-item", {
          bubbles: true,
          detail: { action: "admin" },
        }),
      ),
    );
    assert.equal(await page.$eval("#admin-dialog", (node) => node.open), false);
    await page.$eval("#google-client", (node) => {
      node.value = "second-app-google";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.click("[data-section=configuration]");
    await page.$eval(
      "#frontend-origins",
      (node, value) => {
        node.value = value;
        node.dispatchEvent(new Event("input", { bubbles: true }));
      },
      process.env.TAUTH_CUSTOMER_FRONTEND,
    );
    await page.click("#local-development");
    await page.type("#api-base", process.env.TAUTH_CUSTOMER_API);
    await page.$eval("#configuration", (node) =>
      node.dispatchEvent(new Event("input", { bubbles: true })),
    );
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
          "false" && document.getElementById("field-error").textContent === "",
    );
    await page.click("[data-section=configuration]");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    await page.click("#integration-settings > summary");
    await page.waitForSelector("#integration-ready:not([hidden])");
    await page.click("#export-session-key");
    await page.waitForSelector("#reauth-google #fixture-google-login", {
      visible: true,
    });
    await page.click("#reauth-google #fixture-google-login");
    await page.waitForSelector("#export-key-panel:not([hidden])");
    const otherKey = await page.$eval(
      "#export-key",
      (node) => node.textContent,
    );
    assert.notEqual(otherKey, exportedKey);
    const otherBackend = JSON.parse(
      await page.$eval("#backend-example", (node) => node.textContent),
    );
    await operator("/__customer-config", {
      tenant_id: otherID,
      session_cookie_name: otherBackend.TAUTH_SESSION_COOKIE,
      session_key_base64: otherKey,
      browser_html: await page.$eval(
        "#browser-example",
        (node) => node.textContent,
      ),
    });
    const otherApp = await browser.newPage();
    otherApp.on("pageerror", (error) => errors.push(error.message));
    await otherApp.setRequestInterception(true);
    otherApp.on("request", (request) => {
      if (request.url().startsWith("https://accounts.google.com/"))
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      else if (request.url() === "https://tauth.mprlab.com/tauth.js")
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: fs.readFileSync(
            path.join(__dirname, "../web/tauth.js"),
            "utf8",
          ),
        });
      else void request.continue();
    });
    await otherApp.goto(process.env.TAUTH_CUSTOMER_FRONTEND);
    await otherApp.waitForSelector("#fixture-google-login", { visible: true });
    await otherApp.click("#fixture-google-login");
    await otherApp.waitForFunction(() => getCurrentUser() !== null);
    assert.equal(
      await otherApp.evaluate(
        async (api) => (await apiFetch(api + "/private")).status,
        process.env.TAUTH_CUSTOMER_API,
      ),
      200,
    );
    await otherApp.close();
    // Log out through the public helper while the exported key is displayed.
    await page.evaluate(() => logout());
    await page.waitForSelector("#signed-out:not([hidden])");
    assert.equal(
      await page.$eval("#export-key", (node) => node.textContent),
      "",
    );
    await page.reload();
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    await chooseApp(page, "fixture-app");
    await page.waitForFunction(
      () => document.querySelectorAll("[data-tenant]").length === 3,
    );
    assert.equal(
      await page.$$eval(
        "[data-tenant]",
        (nodes, id) =>
          nodes.some((node) => node.getAttribute("data-tenant") === id),
        otherID,
      ),
      false,
    );
    assert.deepEqual(errors, []);
  },
);

test(
  "tenant sign-in switches and invitation setup follow the active tenant",
  { timeout: 30000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    const tenantID = "another-app-browser";
    const endpoint = `${process.env.TAUTH_CONSOLE_API}/api/management/tenants/${tenantID}/configuration`;
    let captureWrite;
    let failProviderReads = false;
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else if (
        failProviderReads &&
        request.method() === "GET" &&
        request.url() === `${endpoint}/providers`
      ) {
        void request.respond({
          status: 403,
          contentType: "application/json",
          headers: {
            "access-control-allow-origin": new URL(
              process.env.TAUTH_CONSOLE_URL,
            ).origin,
            "access-control-allow-credentials": "true",
          },
          body: JSON.stringify({
            code: "management.forbidden",
            message: "Provider settings are unavailable",
          }),
        });
      } else if (
        captureWrite &&
        request.url() === endpoint &&
        request.method() === "PUT"
      ) {
        const release = captureWrite;
        captureWrite = null;
        release(request);
      } else {
        void request.continue();
      }
    });
    const readPolicy = () =>
      page.evaluate(async (url) => {
        const response = await fetch(url, { credentials: "include" });
        const config = await response.json();
        return { policy: config.sign_in_policy, providers: config.providers };
      }, endpoint);
    const waitUntilStored = () =>
      page.waitForFunction(
        () =>
          document.getElementById("configuration").getAttribute("aria-busy") ===
            "false" &&
          document.getElementById("field-error").textContent === "",
      );
    const textOf = (id) => page.$eval(`#${id}`, (node) => node.textContent);
    const waitForText = (id, text) =>
      page.waitForFunction(
        (node, expected) =>
          document.getElementById(node).textContent.includes(expected),
        {},
        id,
        text,
      );
    // Waits until each named checklist step shows the expected state.
    const waitForSteps = (expected) =>
      page.waitForFunction(
        (want) =>
          !document.getElementById("invitation-setup").hidden &&
          Object.entries(want).every(
            ([step, done]) =>
              document.querySelector(`#invitation-steps [data-step="${step}"]`)
                .dataset.done === String(done),
          ),
        {},
        expected,
      );
    const clickStep = async (step) => {
      const selector = `#invitation-steps [data-step="${step}"] [data-step-action]:not([disabled])`;
      await page.waitForSelector(selector, { visible: true });
      await page.click(selector);
    };
    const section = () =>
      page.evaluate(() =>
        new URLSearchParams(location.hash.slice(1)).get("section"),
      );
    const editSessionLifetime = (duration) =>
      page.$eval(
        "#session-ttl",
        (node, value) => {
          node.value = value;
          node.dispatchEvent(new Event("input", { bubbles: true }));
        },
        duration,
      );
    const saveProviderDraft = (change) =>
      page.evaluate(
        async (url, patch) => {
          const read = await fetch(url, { credentials: "include" });
          const draft = await fetch(url, {
            method: "PATCH",
            credentials: "include",
            headers: {
              "If-Match": read.headers.get("ETag"),
              "Content-Type": "application/json",
              "X-TAuth-CSRF": "1",
            },
            body: JSON.stringify(patch),
          });
          return {
            status: draft.status,
            revision: (await draft.json()).revision,
          };
        },
        `${endpoint}/providers`,
        change,
      );
    const readTenant = () =>
      page.evaluate(
        async (url) => {
          const response = await fetch(url, { credentials: "include" });
          return response.json();
        },
        endpoint.replace(/\/configuration$/, ""),
      );
    const readSessionLifetime = () =>
      page.evaluate(async (url) => {
        const response = await fetch(url, { credentials: "include" });
        return (await response.json()).session_ttl;
      }, endpoint);

    await page.goto(
      `${process.env.TAUTH_CONSOLE_URL}#tenant=${tenantID}&section=invitations`,
    );
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    // The checklist shows every remaining step and activates in place.
    await waitForSteps({ configuration_inactive: false });
    assert.equal(
      await textOf("invitation-setup-title"),
      "Finish invitation setup",
    );
    await clickStep("configuration_inactive");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    assert.equal(await section(), "invitations");
    assert.equal(await textOf("invitation-setup-error"), "");
    await page.click('[data-section="configuration"]');
    await page.waitForSelector("#apple-sign-in:not([disabled])", {
      visible: true,
    });
    // Each provider title is the heading of its own collapsed details.
    const isOpen = (id) => page.$eval(`#${id}`, (node) => node.open);
    const switchLabel = (id) => `.provider-switch:has(#${id})`;
    const providers = [
      ["google-settings", "google-sign-in", "google-client", "Google sign-in"],
      [
        "password-settings",
        "password-sign-in",
        "password-minimum-length",
        "Email and password",
      ],
      ["apple-settings", "apple-sign-in", "apple-client-id", "Apple sign-in"],
    ];
    // A box check reports collapsed fields as visible; checkVisibility does not.
    const waitForShown = (id, shown) =>
      page.waitForFunction(
        (node, expected) =>
          document.getElementById(node).checkVisibility() === expected,
        {},
        id,
        shown,
      );
    const titleRow = (details, toggle) =>
      page.evaluate(
        (detailsID, toggleID) => {
          const bounds = (node) => node.getBoundingClientRect();
          const summary = document.querySelector(`#${detailsID} > summary`);
          const title = bounds(summary.querySelector("h3"));
          const control = bounds(
            document.getElementById(toggleID).closest("label"),
          );
          return {
            offset: Math.abs(
              (title.top + title.bottom - control.top - control.bottom) / 2,
            ),
            gap: control.left - bounds(summary).right,
            below: title.top - control.bottom,
            right: control.right,
          };
        },
        details,
        toggle,
      );
    const desktop = page.viewport();
    for (const [details, toggle, input, title] of providers) {
      const summary = `#${details} > summary`;
      assert.equal(
        await page.$eval(`${summary} h3`, (node) => node.textContent.trim()),
        title,
      );
      assert.equal(await isOpen(details), false);
      await waitForShown(input, false);
      for (const viewport of [desktop, { width: 390, height: 844 }]) {
        await page.setViewport(viewport);
        for (const open of [true, false]) {
          await page.click(`${summary} h3`);
          await waitForShown(input, open);
          await waitForShown(toggle, true);
          const row = await titleRow(details, toggle);
          assert.ok(row.offset <= 1, `${title} row offset ${row.offset}`);
          assert.ok(row.gap >= 0, `${title} overlaps its switch`);
          assert.ok(row.right <= viewport.width);
        }
      }
      // Enlarged text moves the title below the switch instead of under it.
      const setTextSize = (size) =>
        page.evaluate((value) => {
          document.documentElement.style.fontSize = value;
        }, size);
      await setTextSize("30px");
      const enlarged = await titleRow(details, toggle);
      assert.ok(
        enlarged.gap >= 0 || enlarged.below >= 0,
        `${title} overlaps its switch with enlarged text`,
      );
      await setTextSize("");
      await page.setViewport(desktop);
    }
    // The expander and the switch are separate controls with separate names.
    for (const [name, id] of [
      ["Allow sign-in Google sign-in", "google-sign-in"],
      ["Allow sign-in Email and password", "password-sign-in"],
      ["Allow sign-in Apple sign-in", "apple-sign-in"],
    ])
      assert.equal(
        await page.$eval(`::-p-aria(${name})`, (node) => node.id),
        id,
      );
    await page.click("#apple-settings > summary");
    await page.waitForFunction(
      () =>
        document.getElementById("apple-client-id").value ===
        "com.example.browser",
    );
    assert.equal(
      await page.$eval("#apple-native-clients", (node) => node.value),
      "com.example.native",
    );
    assert.equal(
      await page.$eval("#apple-android-redirects", (node) => node.value),
      "com.example.native:/apple",
    );
    assert.match(
      await page.$eval("#apple-key-state", (node) => node.textContent),
      /private key is saved/,
    );
    assert.doesNotMatch(
      await page.$eval("#apple-settings", (node) => node.outerHTML),
      /BEGIN PRIVATE KEY/,
    );

    const firstDraft = await saveProviderDraft({ password: { enabled: true } });
    assert.equal(firstDraft.status, 200);
    await editSessionLifetime("16");
    await page.waitForFunction(() =>
      document
        .getElementById("next-step")
        .textContent.includes("Your edits will save after activation"),
    );
    assert.equal(
      await page.$eval("#password-sign-in", (node) => node.checked),
      true,
    );
    assert.equal(await page.$eval("#session-ttl", (node) => node.value), "16");
    await page.click('[data-section="invitations"]');
    // Requirements follow the saved draft, which already allows passwords.
    await waitForSteps({
      password_disabled: true,
      email_delivery_required: false,
      invitation_url_required: false,
      configuration_inactive: false,
    });
    assert.equal(
      await page.$eval("#password-sign-in", (node) =>
        node.matches(":disabled"),
      ),
      true,
    );
    const newerDraft = await saveProviderDraft({
      apple: { team_id: "NEXTTEAM" },
    });
    assert.equal(newerDraft.status, 200);
    assert.ok(newerDraft.revision > firstDraft.revision);
    // A revision saved in another session stops the activation. The checklist
    // reports it in place.
    await clickStep("configuration_inactive");
    await waitForText("invitation-setup-error", "changed in another session");
    await page.waitForFunction(
      (revision) =>
        document
          .getElementById("next-step")
          .textContent.includes(`Revision ${revision} is saved.`),
      {},
      newerDraft.revision,
    );
    assert.ok((await readTenant()).active_revision < newerDraft.revision);
    await clickStep("configuration_inactive");
    await page.waitForSelector("#configuration-status[hidden]");
    assert.equal(await textOf("invitation-setup-error"), "");
    assert.equal(await section(), "invitations");
    await waitUntilStored();
    assert.equal(await readSessionLifetime(), "16m");
    assert.ok((await readPolicy()).providers.includes("password"));

    await page.click('[data-section="invitations"]');
    await waitForSteps({
      password_disabled: true,
      email_delivery_required: false,
      invitation_url_required: false,
      configuration_inactive: true,
    });
    assert.equal(
      await page.$eval("#invitation-form", (node) => node.hidden),
      true,
    );
    await page.$eval("#invitation-delivery", (node) => {
      node.open = false;
    });
    await clickStep("email_delivery_required");
    assert.equal(
      await page.$eval("#invitation-delivery", (node) => node.open),
      true,
    );
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "delivery-api-key",
    );
    assert.equal(
      await page.$eval("#delivery-api-key", (node) =>
        node.classList.contains("setup-target"),
      ),
      true,
    );
    await waitForText("delivery-guide", "Pingwin API key");
    await clickStep("invitation_url_required");
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "delivery-invitation-url",
    );
    assert.equal(
      await page.$eval("#delivery-api-key", (node) =>
        node.classList.contains("setup-target"),
      ),
      false,
    );
    await waitForText("delivery-guide", "setup page");
    assert.equal(await section(), "invitations");
    assert.equal(
      await page.$eval("#delivery-key-setup", (node) =>
        node.hidden ? "" : node.href,
      ),
      "https://pingwin.fixture.invalid/",
    );
    assert.equal(await page.$("#delivery-server-address"), null);
    assert.equal(await page.$("#delivery-connection-timeout"), null);
    await page.click('[data-section="configuration"]');
    await page.click("#password-sign-in");
    await waitUntilStored();
    await page.click('[data-section="invitations"]');
    await waitForSteps({ password_disabled: false });
    await clickStep("password_disabled");
    await waitUntilStored();
    await waitForSteps({ password_disabled: true });
    assert.equal(
      await page.$eval("#password-sign-in", (node) => node.checked),
      true,
    );
    assert.equal(await section(), "invitations");
    await page.click('[data-section="configuration"]');

    const intercepted = new Promise((resolve) => {
      captureWrite = resolve;
    });
    await page.click("#apple-sign-in");
    const staleWrite = await intercepted;
    const concurrentStatus = await page.evaluate(async (url) => {
      const read = await fetch(url, { credentials: "include" });
      const {
        providers,
        revision,
        session_cookie_name,
        refresh_cookie_name,
        provisioning,
        ...input
      } = await read.json();
      const result = await fetch(url, {
        method: "PUT",
        credentials: "include",
        headers: {
          "If-Match": read.headers.get("ETag"),
          "Content-Type": "application/json",
          "X-TAuth-CSRF": "1",
        },
        body: JSON.stringify({
          ...input,
          sign_in_policy: { ...input.sign_in_policy, google: false },
        }),
      });
      return result.status;
    }, endpoint);
    await staleWrite.continue();
    assert.equal(concurrentStatus, 200);
    assert.equal(await isOpen("apple-settings"), true);
    await waitUntilStored();
    assert.deepEqual(await readPolicy(), {
      policy: { google: false, apple: false, password: true },
      providers: ["password"],
    });
    // A load failure stays next to the Apple title in both states.
    failProviderReads = true;
    await page.reload();
    await waitForText("apple-settings-status", "could not load");
    assert.equal(await isOpen("apple-settings"), false);
    for (const open of [false, true]) {
      if (open) await page.click("#apple-settings > summary");
      await waitForShown("apple-client-id", open);
      await waitForShown("apple-settings-status", true);
      const distance = await page.evaluate(() => {
        const bounds = (id) =>
          document.getElementById(id).getBoundingClientRect();
        return (
          bounds("apple-settings-status").top - bounds("apple-title").bottom
        );
      });
      assert.ok(
        distance >= 0 && distance < 20,
        `Load failure is ${distance}px below the Apple title`,
      );
    }
    failProviderReads = false;
    await page.reload();
    await page.waitForSelector("#apple-sign-in:not([disabled])", {
      visible: true,
    });
    assert.equal(
      await page.$eval("#google-sign-in", (node) => node.checked),
      false,
    );
    assert.equal(
      await page.$eval("#apple-sign-in", (node) => node.checked),
      false,
    );
    // Email and password is the last method that is on, so its switch is locked.
    const passwordLock = () =>
      page.evaluate(() => [
        document.getElementById("password-sign-in").disabled,
        document.getElementById("password-settings-status").textContent,
      ]);
    assert.deepEqual(await passwordLock(), [
      true,
      "Keep one sign-in method on. To stop all sign-ins, use Pause authentication.",
    ]);
    // The switch label changes sign-in without expanding the provider details.
    await page.click(switchLabel("apple-sign-in"));
    assert.deepEqual(await passwordLock(), [false, ""]);
    await waitUntilStored();
    assert.ok((await readPolicy()).providers.includes("apple"));
    assert.equal(await isOpen("apple-settings"), false);
    await page.click(switchLabel("google-sign-in"));
    await waitUntilStored();
    assert.equal(await isOpen("google-settings"), false);
    const restored = await readPolicy();
    assert.ok(restored.providers.includes("google"));
    assert.deepEqual(restored.policy, { password: true });

    await page.click("#authentication-toggle");
    await page.waitForSelector("#suspend-dialog[open]");
    await page.click("#confirm-suspend");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication suspended",
    );
    assert.equal(
      (await saveProviderDraft({ apple: { team_id: "SUSPENDEDTEAM" } })).status,
      200,
    );
    await editSessionLifetime("17");
    await page.waitForFunction(() =>
      document
        .getElementById("next-step")
        .textContent.includes("Your edits will save after activation"),
    );
    await page.click('[data-section="invitations"]');
    await waitForSteps({ configuration_inactive: false });
    await waitForText("invitation-setup", "Resume authentication");
    await clickStep("configuration_inactive");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    await waitUntilStored();
    assert.equal(await readSessionLifetime(), "17m");

    // A tenant can have Apple credentials and a Return URL but no customer API
    // origin. TAuth rejects each Apple change then, so the form stays locked.
    // Invitation delivery needs a frontend origin in the same way.
    await page.evaluateOnNewDocument((url) => {
      const request = window.fetch;
      window.fetch = async (input, init) => {
        const response = await request(input, init);
        if (String(input) !== url || (init?.method ?? "GET") !== "GET")
          return response;
        return new Response(
          JSON.stringify({
            ...(await response.json()),
            api_base_url: "",
            frontend_origins: [],
          }),
          { status: response.status, headers: response.headers },
        );
      };
    }, endpoint);
    await page.reload();
    await page.waitForSelector("#apple-sign-in:not([disabled])");
    await page.click('[data-section="configuration"]');
    await page.click("#apple-settings > summary");
    await waitForShown("apple-android-redirects", true);
    assert.deepEqual(
      await page.evaluate(() => [
        document.getElementById("api-base").value,
        document.getElementById("apple-settings-status").textContent,
        document.getElementById("apple-android-redirects").value,
        document.getElementById("apple-android-redirects").matches(":disabled"),
        document.getElementById("apple-return-url").textContent !== "",
      ]),
      [
        "",
        "Enter the Customer API origin under Application first. Apple returns users through it.",
        "com.example.native:/apple",
        true,
        true,
      ],
    );
    assert.deepEqual(
      await page.evaluate(() => [
        document.getElementById("delivery-lock").textContent,
        document.getElementById("delivery-invitation-url").matches(":disabled"),
        document.getElementById("delivery-reset-url").matches(":disabled"),
        document
          .getElementById("delivery-recovery-enabled")
          .matches(":disabled"),
        document.getElementById("delivery-api-key").matches(":disabled"),
      ]),
      [
        "Enter a frontend origin under Application first. Invitation and password reset pages must use a tenant frontend origin.",
        true,
        true,
        true,
        true,
      ],
    );
  },
);

test(
  "tenant owners save Apple credentials and invitation delivery from console forms",
  { timeout: 60000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const keyDirectory = fs.mkdtempSync(
      path.join(os.tmpdir(), "tauth-apple-key-"),
    );
    t.after(() => fs.rmSync(keyDirectory, { recursive: true, force: true }));
    const appleKey = crypto
      .generateKeyPairSync("ec", { namedCurve: "prime256v1" })
      .privateKey.export({ type: "pkcs8", format: "pem" });
    const appleKeyLine = appleKey.split("\n")[1];
    const keyFile = path.join(keyDirectory, "AuthKey_PROVIDER01.p8");
    const wrongFile = path.join(keyDirectory, "notes.p8");
    fs.writeFileSync(keyFile, appleKey);
    fs.writeFileSync(wrongFile, "not a private key");
    const deliveryKey = `pingwin-${crypto.randomUUID()}`;
    const page = await browser.newPage();
    const errors = [];
    const logs = [];
    const patches = [];
    const providerBodies = [];
    // The next provider PATCH gets this response instead of reaching TAuth.
    let nextPatchFailure = null;
    // When set, the next provider PATCH waits until the test releases it.
    let holdNextPatch = false;
    let heldPatch = null;
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => logs.push(message.text()));
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
        return;
      }
      if (
        request.method() === "PATCH" &&
        request.url().endsWith("/configuration/providers")
      ) {
        patches.push(JSON.parse(request.postData()));
        if (nextPatchFailure) {
          const { status, code } = nextPatchFailure;
          nextPatchFailure = null;
          void request.respond({
            status,
            contentType: "application/json",
            headers: {
              "access-control-allow-origin": new URL(
                process.env.TAUTH_CONSOLE_URL,
              ).origin,
              "access-control-allow-credentials": "true",
            },
            body: JSON.stringify({
              code,
              message: "Provider configuration was not saved",
            }),
          });
          return;
        }
        if (holdNextPatch) {
          holdNextPatch = false;
          heldPatch = request;
          return;
        }
      }
      void request.continue();
    });
    page.on("response", (response) => {
      if (
        response.request().method() !== "OPTIONS" &&
        response.url().endsWith("/configuration/providers")
      )
        providerBodies.push(response.text().catch(() => ""));
    });
    const commit = (selector, value) =>
      page.$eval(
        selector,
        (node, next) => {
          node.value = next;
          node.dispatchEvent(new Event("input", { bubbles: true }));
          node.dispatchEvent(new Event("change", { bubbles: true }));
        },
        value,
      );
    const edit = (selector, value) =>
      page.$eval(
        selector,
        (node, next) => {
          node.value = next;
          node.dispatchEvent(new Event("input", { bubbles: true }));
        },
        value,
      );
    const textOf = (id) => page.$eval(`#${id}`, (node) => node.textContent);
    const waitForText = (id, text) =>
      page.waitForFunction(
        (node, expected) =>
          document.getElementById(node).textContent.includes(expected),
        {},
        id,
        text,
      );
    const waitForSteps = (expected) =>
      page.waitForFunction(
        (want) =>
          !document.getElementById("invitation-setup").hidden &&
          Object.entries(want).every(
            ([step, done]) =>
              document.querySelector(`#invitation-steps [data-step="${step}"]`)
                .dataset.done === String(done),
          ),
        {},
        expected,
      );
    const clickStep = async (step) => {
      const selector = `#invitation-steps [data-step="${step}"] [data-step-action]:not([disabled])`;
      await page.waitForSelector(selector, { visible: true });
      await page.click(selector);
    };
    const waitUntilStored = () =>
      page.waitForFunction(
        () =>
          document.getElementById("configuration").getAttribute("aria-busy") ===
            "false" &&
          document.getElementById("field-error").textContent === "",
      );

    // A separate owner keeps this test's writes within its own mutation budget.
    await page.goto(process.env.TAUTH_CONSOLE_URL);
    await page.evaluate(() => (window.fixtureSubject = "provider-owner"));
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    const create = (path, body) =>
      page.evaluate(
        async (url, payload) => {
          const response = await fetch(url, {
            method: "POST",
            credentials: "include",
            headers: {
              "Content-Type": "application/json",
              "X-TAuth-CSRF": "1",
              "Idempotency-Key": crypto.randomUUID(),
            },
            body: JSON.stringify(payload),
          });
          if (!response.ok)
            throw new Error(
              `${url} returned ${response.status} ${(await response.json()).code}`,
            );
          return (await response.json()).id;
        },
        `${process.env.TAUTH_CONSOLE_API}/api/management/${path}`,
        body,
      );
    const appID = await create("apps", { name: "Provider App" });
    const tenantID = await create("tenants", {
      app_id: appID,
      name: "Provider setup",
      environment: "",
      application_origin: "https://provider.example.com",
      google_web_client_id: "provider-client.apps.googleusercontent.com",
    });
    const otherTenantID = await create("tenants", {
      app_id: appID,
      name: "Other provider tenant",
      environment: "",
      application_origin: "https://provider-other.example.com",
      google_web_client_id: "provider-other.apps.googleusercontent.com",
    });
    const readTenant = () =>
      page.evaluate(
        async (api, id) => {
          const read = async (suffix) =>
            (
              await fetch(`${api}/api/management/tenants/${id}${suffix}`, {
                credentials: "include",
              })
            ).json();
          const [tenant, configuration] = await Promise.all([
            read(""),
            read("/configuration"),
          ]);
          return {
            activeRevision: tenant.active_revision,
            revision: configuration.revision,
            providers: configuration.providers,
            origins: configuration.frontend_origins,
          };
        },
        process.env.TAUTH_CONSOLE_API,
        tenantID,
      );
    await page.goto(
      `${process.env.TAUTH_CONSOLE_URL}#${new URLSearchParams({ app: appID, tenant: tenantID, section: "configuration" })}`,
    );
    await page.reload();
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );

    await page.waitForFunction(
      () =>
        document.getElementById("tenant-state").textContent ===
        "Authentication active",
    );
    await page.click("#apple-settings > summary");
    const waitForNeed = (form, field, text) =>
      page.waitForFunction(
        (need, id, expected) => {
          const node = document.getElementById(need);
          return (
            !node.hidden &&
            node.previousElementSibling.id === id &&
            node.textContent.includes(expected)
          );
        },
        {},
        `${form}-need`,
        field,
        text,
      );
    // Apple needs the customer API origin, so its fields stay locked and the
    // section names the missing field.
    await waitForText(
      "apple-settings-status",
      "Enter the Customer API origin under Application first.",
    );
    for (const id of [
      "apple-client-id",
      "apple-android-redirects",
      "apple-private-key",
      "apple-sign-in",
    ])
      assert.equal(
        await page.$eval(`#${id}`, (node) => node.matches(":disabled")),
        true,
        id,
      );

    // TAuth derives the Return URL from the customer API origin, and the Key ID
    // from the key file name, so the owner types neither.
    assert.equal(await page.$("#apple-redirect-uri"), null);
    await waitForText("apple-return-help", "follows the Customer API origin");
    assert.equal(
      await page.$eval("#copy-apple-return-url", (node) => node.hidden),
      true,
    );
    // An autosave keeps a partly typed origin, so the owner can finish it.
    await page.click("#api-base");
    await edit("#frontend-origins", "https://provider.example.com\n");
    await edit("#api-base", "https://api.provider.example.com:");
    await waitUntilStored();
    await page.waitForFunction(
      () => !document.getElementById("apple-credentials").disabled,
    );
    const originText = () =>
      page.evaluate(() =>
        ["api-base", "frontend-origins"].map(
          (id) => document.getElementById(id).value,
        ),
      );
    assert.deepEqual(await originText(), [
      "https://api.provider.example.com:",
      "https://provider.example.com\n",
    ]);
    await page.keyboard.press("End");
    await page.keyboard.type("8443/");
    await waitUntilStored();
    await waitForText(
      "apple-return-url",
      "https://api.provider.example.com:8443/auth/apple/callback",
    );
    // The field shows the stored origin after the owner leaves it.
    await page.focus("#frontend-origins");
    await page.focus("#api-base");
    assert.deepEqual(await originText(), [
      "https://api.provider.example.com:8443",
      "https://provider.example.com",
    ]);
    await edit("#api-base", "https://api.provider.example.com/");
    await waitUntilStored();
    assert.equal(
      await textOf("apple-settings-status"),
      "Add the Apple credentials first.",
    );
    await waitForText(
      "apple-return-url",
      "https://api.provider.example.com/auth/apple/callback",
    );
    assert.equal(
      await page.$eval("#copy-apple-return-url", (node) => node.hidden),
      false,
    );
    await commit("#apple-client-id", "com.example.provider");
    await waitForNeed("apple", "apple-team-id", "Enter the Team ID");
    await commit("#apple-android-redirects", "com.example.provider:/apple");
    await commit("#apple-team-id", "PROVIDERTM");
    await waitForNeed(
      "apple",
      "apple-private-key",
      "Choose the .p8 private key file",
    );
    assert.equal(
      await page.$eval("#apple-key-id", (node) => node.readOnly),
      true,
    );
    await (await page.$("#apple-private-key")).uploadFile(wrongFile);
    await page.waitForFunction(
      () =>
        document
          .getElementById("apple-private-key")
          .getAttribute("aria-invalid") === "true",
    );
    await waitForNeed(
      "apple",
      "apple-private-key",
      "Choose the .p8 private key file",
    );
    assert.equal(patches.length, 0);
    await (await page.$("#apple-private-key")).uploadFile(keyFile);
    await waitForText("apple-credentials-status", "is saved but not active");
    assert.equal(patches.length, 1);
    assert.deepEqual(patches[0], {
      apple: {
        enabled: true,
        client_id: "com.example.provider",
        native_client_ids: [],
        android_redirect_uris: ["com.example.provider:/apple"],
        team_id: "PROVIDERTM",
        key_id: "PROVIDER01",
        private_key: appleKey.trim(),
      },
    });
    assert.equal(
      await page.$eval("#apple-key-id", (node) => node.value),
      "PROVIDER01",
    );
    assert.equal(
      await page.$eval("#apple-key-id", (node) => node.readOnly),
      true,
    );
    await waitForText("api-base-help", "register the new Return URL at Apple");
    assert.equal(
      await page.$eval("#apple-private-key", (node) => node.value),
      "",
    );
    await waitForText("apple-key-state", "A private key is saved");
    await page.waitForSelector("#activate-configuration", { visible: true });
    await page.click("#activate-configuration");
    await page.waitForSelector("#configuration-status[hidden]");
    await page.waitForSelector("#apple-sign-in:not([disabled])");
    assert.ok((await readTenant()).providers.includes("apple"));

    // Configuration keeps the values that Apple and the invitations depend on.
    await edit("#api-base", "");
    await waitForNeed(
      "configuration",
      "api-base",
      "Apple sign-in returns through this origin",
    );
    await edit("#api-base", "https://api.provider.example.com");
    await waitUntilStored();

    // An unsaved edit survives the refresh after a Configuration save, and the
    // owner's override keeps Apple off through later provider activations.
    await edit("#apple-team-id", "UNSAVEDTM1");
    await page.click("#apple-sign-in");
    await waitUntilStored();
    await page.waitForFunction(
      () => !document.getElementById("apple-sign-in").checked,
    );
    assert.equal((await readTenant()).providers.includes("apple"), false);
    assert.equal(
      await page.$eval("#apple-team-id", (node) => node.value),
      "UNSAVEDTM1",
    );
    await page.click('[data-section="invitations"]');
    await page.waitForFunction(
      () => document.getElementById("invitation-delivery").open,
    );
    assert.equal(
      await page.$eval("#delivery-recovery-enabled", (node) => node.disabled),
      true,
    );
    await waitForText("delivery-recovery-help", "password sign-in");
    await commit(
      "#delivery-invitation-url",
      "https://elsewhere.example.com/invite",
    );
    await waitForNeed(
      "delivery",
      "delivery-invitation-url",
      "https://provider.example.com",
    );
    assert.equal(
      await page.$eval("#delivery-invitation-url", (node) =>
        node.getAttribute("aria-invalid"),
      ),
      "true",
    );
    await commit(
      "#delivery-invitation-url",
      "https://provider.example.com/invite",
    );
    await waitForNeed("delivery", "delivery-api-key", "Pingwin API key");
    assert.equal(patches.length, 1);
    // A stale ETag retries with the same values after reading the latest revision.
    nextPatchFailure = {
      status: 412,
      code: "management.configuration_changed",
    };
    await commit("#delivery-api-key", deliveryKey);
    await waitForText("delivery-status", "is saved but not active");
    assert.equal(patches.length, 3);
    assert.deepEqual(patches[2], patches[1]);
    assert.deepEqual(patches[2], {
      email_delivery: {
        password_invitation_url: "https://provider.example.com/invite",
        api_key: deliveryKey,
      },
    });
    assert.equal(
      await page.$eval("#delivery-api-key", (node) => node.value),
      "",
    );
    await waitForText("delivery-key-state", "A key is saved");
    assert.equal(
      await page.$eval("#apple-team-id", (node) => node.value),
      "UNSAVEDTM1",
    );
    // The saved delivery draft completes two steps; activation and password remain.
    await waitForSteps({
      password_disabled: false,
      email_delivery_required: true,
      invitation_url_required: true,
      configuration_inactive: false,
    });
    await clickStep("configuration_inactive");
    await waitForSteps({ configuration_inactive: true });
    assert.equal((await readTenant()).providers.includes("apple"), false);
    assert.equal(
      await page.$eval("#apple-sign-in", (node) => node.checked),
      false,
    );
    await clickStep("password_disabled");
    await waitUntilStored();
    await page.waitForFunction(
      () =>
        !document.getElementById("invitation-form").hidden &&
        document.getElementById("invitation-setup").hidden,
    );

    // Rate limiting keeps the edit and retries it.
    nextPatchFailure = { status: 429, code: "management.rate_limited" };
    await commit(
      "#delivery-invitation-url",
      "https://provider.example.com/join",
    );
    await waitForText("delivery-error", "are not saved yet. Retrying");
    await waitForText("delivery-status", "is saved but not active");
    assert.deepEqual(patches.slice(3), [
      {
        email_delivery: {
          password_invitation_url: "https://provider.example.com/join",
        },
      },
      {
        email_delivery: {
          password_invitation_url: "https://provider.example.com/join",
        },
      },
    ]);
    assert.equal(await textOf("delivery-error"), "");

    // Activation waits for a provider save in progress and applies its revision.
    holdNextPatch = true;
    await commit(
      "#delivery-invitation-url",
      "https://provider.example.com/invite",
    );
    await page.waitForFunction(
      () =>
        document.getElementById("delivery-fields").getAttribute("aria-busy") ===
        "true",
    );
    while (!heldPatch) await new Promise((resolve) => setTimeout(resolve, 20));
    await page.click('[data-section="configuration"]');
    await page.click("#activate-configuration");
    await heldPatch.continue();
    await page.waitForSelector("#configuration-status[hidden]");
    assert.equal(await textOf("field-error"), "");
    const activated = await readTenant();
    assert.equal(activated.activeRevision, activated.revision);
    assert.deepEqual(patches[5], {
      email_delivery: {
        password_invitation_url: "https://provider.example.com/invite",
      },
    });

    await edit("#frontend-origins", "https://next.example.com");
    await waitForNeed(
      "configuration",
      "frontend-origins",
      "Keep https://provider.example.com.",
    );
    // The held edit saves after the owner completes what it needs elsewhere.
    await edit(
      "#frontend-origins",
      "https://provider.example.com\nhttps://next.example.com",
    );
    await waitUntilStored();
    await edit("#frontend-origins", "https://next.example.com");
    await page.waitForSelector("#configuration-need:not([hidden])");
    await commit("#delivery-invitation-url", "https://next.example.com/invite");
    await waitForText("next-step", "Your edits will save after activation.");
    assert.equal(
      await page.$eval("#configuration-need", (node) => node.hidden),
      true,
    );
    await page.click("#activate-configuration");
    await page.waitForSelector("#configuration-status[hidden]");
    await waitUntilStored();
    assert.deepEqual((await readTenant()).origins, [
      "https://next.example.com",
    ]);

    nextPatchFailure = {
      status: 409,
      code: "management.configuration_draft_conflict",
    };
    await commit("#apple-team-id", "CONFLICT01");
    await waitForText(
      "apple-settings-status",
      "Activate the pending configuration revision",
    );
    assert.equal(
      await page.$eval("#apple-credentials", (node) => node.disabled),
      true,
    );
    await page.reload();
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );
    await page.click("#apple-settings > summary");
    await page.waitForFunction(
      () => !document.getElementById("apple-credentials").disabled,
    );
    nextPatchFailure = {
      status: 409,
      code: "management.configuration_provisioning_bound",
    };
    await commit("#apple-team-id", "BOUND00001");
    await waitForText(
      "apple-settings-status",
      "deployment contribution manages its Apple credentials",
    );
    assert.equal(
      await page.$eval("#apple-credentials", (node) => node.disabled),
      true,
    );
    await waitForText(
      "delivery-lock",
      "deployment contribution manages its delivery settings",
    );

    // Incomplete edits hold the tenant once; leaving again discards them.
    await page.reload();
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );
    await page.click('[data-section="invitations"]');
    await page.waitForFunction(
      () => !document.getElementById("delivery-fields").disabled,
    );
    await edit("#delivery-invitation-url", "");
    await edit("#delivery-api-key", "unsaved-key");
    await clickTenant(page, otherTenantID);
    await waitForText("delivery-error", "leave again to discard them");
    assert.equal(await textOf("tenant-id"), tenantID);
    assert.equal(
      await page.evaluate(() => document.activeElement.id),
      "delivery-invitation-url",
    );
    await clickTenant(page, otherTenantID);
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      otherTenantID,
    );
    assert.equal(
      await page.$eval("#delivery-api-key", (node) => node.value),
      "",
    );
    assert.equal(await page.$eval("#apple-team-id", (node) => node.value), "");
    assert.doesNotMatch(
      await textOf("apple-settings-status"),
      /deployment contribution/,
    );

    // Edits in a form that locked later also need a second attempt to leave.
    await edit("#api-base", "https://api.provider-other.example.com");
    await waitUntilStored();
    await page.waitForFunction(
      () => !document.getElementById("apple-credentials").disabled,
    );
    await edit("#apple-team-id", "LOCKEDTM01");
    await edit("#api-base", "");
    await waitUntilStored();
    await page.waitForFunction(
      () => document.getElementById("apple-credentials").disabled,
    );
    await clickTenant(page, tenantID);
    await waitForText(
      "apple-credentials-error",
      "Enter the Customer API origin under Application first.",
    );
    await waitForText(
      "apple-credentials-error",
      "Leave again to discard them.",
    );
    assert.equal(await textOf("tenant-id"), otherTenantID);
    await clickTenant(page, tenantID);
    await page.waitForFunction(
      (id) => document.getElementById("tenant-id").textContent === id,
      {},
      tenantID,
    );

    // Recovery uses the saved Pingwin key and its own trusted page. It never
    // changes how the tenant handles invitations or enables account management.
    assert.equal(patches.length, 9);
    const openDelivery = async () => {
      await page.click('[data-section="invitations"]');
      await page.waitForSelector("#delivery-recovery-enabled:enabled");
      if (!(await page.$eval("#invitation-delivery", (node) => node.open)))
        await page.click("#invitation-delivery > summary");
    };
    const activateRecoveryChange = async () => {
      await page.click('[data-section="configuration"]');
      await page.waitForSelector("#activate-configuration", { visible: true });
      await page.click("#activate-configuration");
      await page.waitForSelector("#configuration-status[hidden]");
      const saved = await readTenant();
      assert.equal(saved.activeRevision, saved.revision);
    };
    await openDelivery();
    await page.click("#delivery-recovery-enabled");
    await waitForNeed("delivery", "delivery-reset-url", "password reset URL");
    await commit("#delivery-reset-url", "https://elsewhere.example.com/reset");
    await waitForNeed(
      "delivery",
      "delivery-reset-url",
      "https://next.example.com",
    );
    assert.equal(patches.length, 9);
    const resetURL = "https://next.example.com/reset";
    await commit("#delivery-reset-url", resetURL);
    await waitForText("delivery-status", "is saved but not active");
    assert.deepEqual(patches[9], {
      password: { recovery_enabled: true },
      email_delivery: { password_reset_url: resetURL },
    });
    await activateRecoveryChange();
    await page.reload();
    await waitForText("tenant-id", tenantID);
    await openDelivery();
    assert.equal(
      await page.$eval("#delivery-recovery-enabled", (node) => node.checked),
      true,
    );
    assert.equal(
      await page.$eval("#delivery-reset-url", (node) => node.value),
      resetURL,
    );
    assert.equal(
      await page.$eval("#delivery-invitation-url", (node) => node.value),
      "https://next.example.com/invite",
    );
    await page.click("#delivery-recovery-enabled");
    await waitForText("delivery-status", "is saved but not active");
    assert.deepEqual(patches[10], { password: { recovery_enabled: false } });
    await activateRecoveryChange();
    assert.equal(
      await page.$eval("#delivery-reset-url", (node) => node.value),
      resetURL,
    );

    // A deployment contribution owns the Return URL of a bound tenant, so the
    // console sends an empty customer API origin.
    await page.evaluateOnNewDocument((path) => {
      const request = window.fetch;
      window.fetch = async (input, init) => {
        const response = await request(input, init);
        if (!String(input).endsWith(path) || (init?.method ?? "GET") !== "GET")
          return response;
        return new Response(
          JSON.stringify({ ...(await response.json()), provisioning: {} }),
          { status: response.status, headers: response.headers },
        );
      };
    }, `/tenants/${tenantID}/configuration`);
    await page.reload();
    await waitForText(
      "apple-settings-status",
      "deployment contribution manages its Apple credentials",
    );
    await page.waitForFunction(
      () => document.getElementById("apple-return-url").textContent !== "",
    );
    const emptyOrigin = page.waitForRequest(
      (request) =>
        request.method() === "PUT" && request.url().endsWith("/configuration"),
      { timeout: 5000 },
    );
    await edit("#api-base", "");
    assert.equal(JSON.parse((await emptyOrigin).postData()).api_base_url, "");

    const bodies = await Promise.all(providerBodies);
    assert.ok(bodies.length > 0);
    for (const secret of [appleKeyLine, deliveryKey, "unsaved-key"]) {
      assert.equal(
        bodies.some((body) => body.includes(secret)),
        false,
      );
      assert.equal(
        logs.some((line) => line.includes(secret)),
        false,
      );
      assert.equal(
        await page.evaluate(
          (value) => document.documentElement.outerHTML.includes(value),
          secret,
        ),
        false,
      );
    }
    assert.equal(patches.length, 11);
    assert.deepEqual(errors, []);
  },
);

test(
  "held and interrupted edits tell the owner what they still need",
  { timeout: 30000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    page.setDefaultTimeout(8000);
    const management = `${process.env.TAUTH_CONSOLE_API}/api/management`;
    const errors = [];
    let endpoint = "";
    let captureWrite = null;
    let failProviderReads = false;
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else if (
        failProviderReads &&
        request.method() === "GET" &&
        request.url() === `${endpoint}/configuration/providers`
      ) {
        void respondWithError(request, 403, "management.forbidden");
      } else if (
        captureWrite &&
        request.method() === captureWrite.method &&
        request.url() === endpoint + captureWrite.path
      ) {
        const { release } = captureWrite;
        captureWrite = null;
        release(request);
      } else void request.continue();
    });
    const textOf = (id) => page.$eval(`#${id}`, (node) => node.textContent);
    const waitForText = (id, text) =>
      page.waitForFunction(
        (node, expected) =>
          document.getElementById(node).textContent.includes(expected),
        {},
        id,
        text,
      );
    const waitUntilStored = () =>
      page.waitForFunction(
        () =>
          document.getElementById("configuration").getAttribute("aria-busy") ===
            "false" &&
          document.getElementById("configuration-need").hidden &&
          document.getElementById("field-error").textContent === "",
      );
    const clickStep = async (step) => {
      const selector = `#invitation-steps [data-step="${step}"] [data-step-action]:not([disabled])`;
      await page.waitForSelector(selector, { visible: true });
      await page.click(selector);
    };
    const editSessionLifetime = (minutes) =>
      page.$eval(
        "#session-ttl",
        (node, value) => {
          node.value = value;
          node.dispatchEvent(new Event("input", { bubbles: true }));
        },
        minutes,
      );
    const read = (url) =>
      page.evaluate(
        async (target) =>
          (await fetch(target, { credentials: "include" })).json(),
        url,
      );
    const create = (path, body) =>
      page.evaluate(
        async (url, payload) => {
          const response = await fetch(url, {
            method: "POST",
            credentials: "include",
            headers: {
              "Content-Type": "application/json",
              "X-TAuth-CSRF": "1",
              "Idempotency-Key": crypto.randomUUID(),
            },
            body: JSON.stringify(payload),
          });
          if (!response.ok) throw new Error(`${url} ${response.status}`);
          return (await response.json()).id;
        },
        `${management}/${path}`,
        body,
      );
    const suspend = async () => {
      await page.click("#authentication-toggle");
      await page.waitForSelector("#suspend-dialog[open]");
      await page.click("#confirm-suspend");
      await waitForText("tenant-state", "Authentication suspended");
    };

    // A separate owner keeps this test's writes within its own mutation budget.
    await page.goto(process.env.TAUTH_CONSOLE_URL);
    await page.evaluate(() => (window.fixtureSubject = "held-edit-owner"));
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    const appID = await create("apps", { name: "Held edit App" });
    const tenantID = await create("tenants", {
      app_id: appID,
      name: "Held edits",
      environment: "",
      application_origin: "https://held.example.com",
      google_web_client_id: "held-client.apps.googleusercontent.com",
    });
    endpoint = `${management}/tenants/${tenantID}`;
    await page.goto(
      `${process.env.TAUTH_CONSOLE_URL}#${new URLSearchParams({ app: appID, tenant: tenantID, section: "invitations" })}`,
    );
    await page.reload();
    await waitForText("tenant-state", "Authentication active");

    // Another incomplete edit holds the password switch. The checklist opens
    // the field that the edit needs.
    await editSessionLifetime("120");
    await clickStep("password_disabled");
    await page.waitForFunction(
      () => document.activeElement.id === "session-ttl",
    );
    assert.equal(
      await page.$eval("#configuration", (node) => node.hidden),
      false,
    );
    assert.equal(await textOf("configuration-need"), "Enter 1 to 60 minutes.");
    await editSessionLifetime("16");
    await waitUntilStored();
    const saved = await read(`${endpoint}/configuration`);
    assert.equal(saved.session_ttl, "16m");
    assert.ok(saved.providers.includes("password"));

    // Other actions keep a held edit and the mark on its field.
    await editSessionLifetime("120");
    await page.waitForSelector("#configuration-need:not([hidden])");
    const heldMark = () =>
      page.$eval("#session-ttl", (node) => node.getAttribute("aria-invalid"));
    await page.click("#create-app");
    await page.type("#app-name", "Second App");
    await page.click("#confirm-app");
    await page.waitForSelector("#app-dialog:not([open])");
    await page.waitForFunction(
      () => !document.getElementById("authentication-toggle").disabled,
    );
    assert.equal(await heldMark(), "true");
    await suspend();
    assert.equal(await heldMark(), "true");
    await waitForText("next-step", "Complete the marked field first.");
    await editSessionLifetime("18");
    await waitUntilStored();

    // Checklist activation waits for a save in progress.
    await page.click('[data-section="invitations"]');
    const nextWrite = (method, path) =>
      new Promise((release) => {
        captureWrite = { method, path, release };
      });
    let held = nextWrite("PUT", "/configuration");
    await editSessionLifetime("19");
    const savingWrite = await held;
    await clickStep("configuration_inactive");
    await waitForText("invitation-steps", "Activating…");
    assert.equal((await read(endpoint)).state, "suspended");
    await savingWrite.continue();
    await waitForText("tenant-state", "Authentication active");
    assert.equal(await textOf("invitation-setup-error"), "");
    assert.equal((await read(`${endpoint}/configuration`)).session_ttl, "19m");

    // It also waits for a name that is saving.
    await suspend();
    held = nextWrite("PATCH", "");
    await page.click("#rename");
    await page.$eval("#edited-name", (node) => {
      node.value = "Renamed while paused";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    const savingName = await held;
    await clickStep("configuration_inactive");
    await waitForText("invitation-steps", "Activating…");
    await savingName.continue();
    await waitForText("tenant-state", "Authentication active");

    // A save that loses to another session stops the activation with a reason.
    await suspend();
    await page.waitForSelector(
      '#invitation-steps [data-step="configuration_inactive"] [data-step-action]:not([disabled])',
      { visible: true },
    );
    held = nextWrite("PUT", "/configuration");
    await page.evaluate(() => {
      const lifetime = document.getElementById("session-ttl");
      lifetime.value = "20";
      lifetime.dispatchEvent(new Event("input", { bubbles: true }));
      document
        .querySelector(
          '[data-step="configuration_inactive"] [data-step-action]',
        )
        .click();
    });
    const losingWrite = await held;
    const otherStatus = await page.evaluate(async (url) => {
      const current = await fetch(url, { credentials: "include" });
      const {
        frontend_origins,
        api_base_url,
        local_development,
        session_ttl,
        refresh_ttl,
      } = await current.json();
      const response = await fetch(url, {
        method: "PUT",
        credentials: "include",
        headers: {
          "Content-Type": "application/json",
          "X-TAuth-CSRF": "1",
          "If-Match": current.headers.get("ETag"),
        },
        body: JSON.stringify({
          google_web_client_id: "other-client.apps.googleusercontent.com",
          frontend_origins,
          api_base_url,
          local_development,
          session_ttl,
          refresh_ttl,
        }),
      });
      return response.status;
    }, `${endpoint}/configuration`);
    assert.equal(otherStatus, 200);
    await losingWrite.continue();
    await waitForText("invitation-setup-error", "are not saved yet");
    assert.equal((await read(endpoint)).state, "suspended");
    await clickStep("configuration_inactive");
    await waitForText("tenant-state", "Authentication active");
    await waitUntilStored();
    assert.equal((await read(`${endpoint}/configuration`)).session_ttl, "20m");

    // A failed background read keeps the reason that a loaded form is locked.
    const originNeeded =
      "Enter the Customer API origin under Application first.";
    await page.click('[data-section="configuration"]');
    await waitForText("apple-settings-status", originNeeded);
    failProviderReads = true;
    const failedRead = page.waitForResponse(
      (response) =>
        response.url() === `${endpoint}/configuration/providers` &&
        response.status() === 403,
    );
    await editSessionLifetime("17");
    await failedRead;
    await waitUntilStored();
    await page.evaluate(
      () => new Promise((resolve) => setTimeout(resolve, 100)),
    );
    const status = await textOf("apple-settings-status");
    assert.ok(status.includes(originNeeded), status);
    assert.deepEqual(errors, []);
  },
);

test(
  "tenant password policy persists automatically and clears without affecting another tenant",
  { timeout: 30000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    const errors = [];
    let configurationWrites = 0;
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      if (
        request.method() === "PUT" &&
        request.url().endsWith("/configuration")
      ) {
        configurationWrites++;
      }
      if (request.url().startsWith("https://accounts.google.com/")) {
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      } else {
        void request.continue();
      }
    });
    await page.goto(process.env.TAUTH_CONSOLE_URL);
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    await chooseApp(page, "fixture-app");
    await page.waitForSelector('[data-tenant="imported-browser"]', {
      visible: true,
    });
    await clickTenant(page, "imported-browser");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "imported-browser",
    );
    await page.click('[data-section="configuration"]');
    await page.$eval("#password-settings", (node) => {
      node.open = true;
    });
    assert.equal(
      await page.$eval("#password-minimum-length", (node) => node.value),
      "",
    );
    await page.$eval("#password-minimum-length", (node) => {
      node.value = "15";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.click("#password-character-mix");
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
        "false",
    );
    const read = (id) =>
      page.evaluate(
        async ({ api, id }) => {
          const response = await fetch(
            `${api}/api/management/tenants/${id}/configuration`,
            { credentials: "include" },
          );
          if (!response.ok) throw new Error("Configuration unavailable");
          return response.json();
        },
        { api: process.env.TAUTH_CONSOLE_API, id },
      );
    assert.deepEqual((await read("imported-browser")).password_policy, {
      minimum_length: 15,
      require_character_mix: true,
    });
    const savedWrites = configurationWrites;
    for (const incomplete of ["-", "1e", "2000", "8.5"]) {
      await page.$eval("#password-minimum-length", (node) => node.select());
      await page.keyboard.type(incomplete);
      assert.equal(
        await page.$eval(
          "#password-minimum-length",
          (node) => !node.validity.valid,
        ),
        true,
      );
      await page.evaluate(
        () => new Promise((resolve) => setTimeout(resolve, 750)),
      );
      assert.equal(configurationWrites, savedWrites);
      assert.deepEqual((await read("imported-browser")).password_policy, {
        minimum_length: 15,
        require_character_mix: true,
      });
      assert.equal(
        await page.$eval("#password-minimum-length", (node) =>
          node.getAttribute("aria-invalid"),
        ),
        "true",
      );
      assert.match(
        await page.$eval("#configuration-need", (node) => node.textContent),
        /whole number/,
      );
    }
    await page.$eval("#password-minimum-length", (node) => {
      node.value = "15";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
        "false",
    );
    await clickTenant(page, "unnamed-browser");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "unnamed-browser",
    );
    assert.equal(
      await page.$eval("#password-minimum-length", (node) => node.value),
      "",
    );
    assert.equal(
      await page.$eval("#password-character-mix", (node) => node.checked),
      false,
    );
    await clickTenant(page, "imported-browser");
    await page.waitForFunction(
      () =>
        document.getElementById("tenant-id").textContent === "imported-browser",
    );
    assert.equal(
      await page.$eval("#password-minimum-length", (node) => node.value),
      "15",
    );
    await page.$eval("#password-minimum-length", (node) => {
      node.value = "";
      node.dispatchEvent(new Event("input", { bubbles: true }));
    });
    await page.click("#password-character-mix");
    await page.waitForFunction(
      () =>
        document.getElementById("configuration").getAttribute("aria-busy") ===
        "false",
    );
    assert.deepEqual((await read("imported-browser")).password_policy, {
      minimum_length: 0,
      require_character_mix: false,
    });
    assert.deepEqual((await read("unnamed-browser")).password_policy, {
      minimum_length: 0,
      require_character_mix: false,
    });
    assert.deepEqual(errors, []);
  },
);

test(
  "tenant owners restrict sign-in to listed emails without locking everyone out",
  { timeout: 60000 },
  async (t) => {
    const browser = await launchConsoleBrowser(t, [BACK_FORWARD_CACHE_OFF]);
    const page = await browser.newPage();
    const errors = [];
    const writes = [];
    page.on("pageerror", (error) => errors.push(error.message));
    await page.setRequestInterception(true);
    page.on("request", (request) => {
      if (
        request.method() === "PUT" &&
        request.url().endsWith("/configuration")
      )
        writes.push(JSON.parse(request.postData()).allowed_users);
      if (request.url().startsWith("https://accounts.google.com/"))
        void request.respond({
          status: 200,
          contentType: "text/javascript",
          body: googleScript,
        });
      else void request.continue();
    });
    await page.goto(process.env.TAUTH_CONSOLE_URL);
    await page.waitForSelector("#fixture-google-login", { visible: true });
    await page.locator("#console-header #fixture-google-login").click();
    await page.waitForSelector("#workspace:not([hidden])");
    await chooseApp(page, "fixture-app");
    const open = async (id) => {
      await page.waitForSelector(`[data-tenant="${id}"]`, { visible: true });
      await clickTenant(page, id);
      await page.waitForFunction(
        (id) => document.getElementById("tenant-id").textContent === id,
        {},
        id,
      );
      await page.click('[data-section="configuration"]');
      await page.$eval("#allowed-users-settings", (node) => {
        node.open = true;
      });
    };
    const text = (selector) =>
      page.$eval(selector, (node) => node.textContent.trim());
    const saved = async (count) => {
      await page.waitForFunction(
        () =>
          document.getElementById("configuration").getAttribute("aria-busy") ===
          "false",
      );
      assert.equal(writes.length, count);
      return page.evaluate(async (api) => {
        const response = await fetch(
          `${api}/api/management/tenants/imported-browser/configuration`,
          { credentials: "include" },
        );
        return (await response.json()).allowed_users;
      }, process.env.TAUTH_CONSOLE_API);
    };
    const held = (message) =>
      page.waitForFunction(
        (message) =>
          document
            .getElementById("configuration-need")
            .textContent.includes(message),
        {},
        message,
      );
    await open("imported-browser");
    assert.equal(
      await text("#allowed-users-status"),
      "All emails can sign in.",
    );
    assert.equal(await page.$("#allowed-users-list:not([hidden])"), null);

    await page.click("#restrict-users");
    await held("at least one email");
    await page.type("#allowed-users", "Owner@Example.com\nreader");
    await held("Correct reader");
    assert.equal(
      await text("#allowed-users-status"),
      "All emails can sign in.",
    );
    assert.deepEqual(writes, []);
    // A pause while the owner types must not end the access of users who are not listed yet.
    await page.type("#allowed-users", "@example.com");
    await page.evaluate(() => window.dispatchEvent(new Event("focus")));
    await new Promise((resolve) => setTimeout(resolve, 1500));
    assert.deepEqual(writes, []);
    assert.equal(
      await text("#allowed-users-status"),
      "All emails can sign in.",
    );
    await page.keyboard.press("Tab");
    assert.deepEqual(await saved(1), [
      "owner@example.com",
      "reader@example.com",
    ]);
    assert.equal(
      await text("#allowed-users-status"),
      "Only 2 listed emails can sign in.",
    );

    await open("unnamed-browser");
    assert.equal(
      await text("#allowed-users-status"),
      "All emails can sign in.",
    );
    await open("imported-browser");
    assert.equal(
      await page.$eval("#allowed-users", (node) => node.value),
      "owner@example.com\nreader@example.com",
    );
    await page.click("#restrict-users");
    assert.equal(await saved(2), null);
    assert.equal(
      await text("#allowed-users-status"),
      "All emails can sign in.",
    );
    assert.deepEqual(errors, []);
  },
);

async function operator(resource, body) {
  return new Promise((resolve, reject) => {
    const request = https.request(
      process.env.TAUTH_BROWSER_OPERATOR_URL + resource,
      {
        method: "POST",
        rejectUnauthorized: false,
        headers: { "Content-Type": "application/json" },
      },
      (response) => {
        response.resume();
        response.on("end", () =>
          response.statusCode === 204
            ? resolve()
            : reject(
                new Error("Operator fixture failed: " + response.statusCode),
              ),
        );
      },
    );
    request.on("error", reject);
    request.end(JSON.stringify(body));
  });
}
async function operatorStatus(url, headers) {
  return new Promise((resolve, reject) => {
    https
      .get(url, { rejectUnauthorized: false, headers }, (response) => {
        response.resume();
        response.on("end", () => resolve(response.statusCode));
      })
      .on("error", reject);
  });
}

async function respondWithError(request, status, code) {
  await request.respond({
    status,
    contentType: "application/json",
    headers: {
      "Access-Control-Allow-Origin": new URL(process.env.TAUTH_CONSOLE_URL)
        .origin,
      "Access-Control-Allow-Credentials": "true",
    },
    body: JSON.stringify({
      code,
      message: "The fixture rejected this change.",
      request_id: "rejection-fixture",
    }),
  });
}

// The fixed header can cover a tenant row that is inside the viewport.
async function clickTenant(page, id) {
  await page.$eval(`[data-tenant="${id}"]`, (node) =>
    node.scrollIntoView({ block: "center" }),
  );
  await page.click(`[data-tenant="${id}"]`);
}
async function chooseApp(page, id) {
  const selector = `[data-app="${id}"]`;
  if (
    (await page.$eval(selector, (node) =>
      node.getAttribute("aria-expanded"),
    )) !== "true"
  )
    await page.click(selector);
}
