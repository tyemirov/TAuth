// @ts-check
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs/promises");
const path = require("node:path");
const { pathToFileURL } = require("node:url");
const puppeteer = require("puppeteer");

const docs = path.join(__dirname, "..", "docs");
const publicOrigin = "https://tauth.mprlab.com";

async function renderLocalPage(page, filename) {
  const url = pathToFileURL(path.join(docs, filename));
  const response = await page.goto(url.href, { waitUntil: "domcontentloaded" });
  assert.equal(response.status(), 200);
}

// Chromium focuses a fragment target on a later rendering update, after the URL changes.
// Page scripts are disabled, so the wait polls from Node.
async function waitForFocus(page, id) {
  const deadline = Date.now() + 5000;
  let focused = await page.evaluate(() => document.activeElement.id);
  while (focused !== id && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 25));
    focused = await page.evaluate(() => document.activeElement.id);
  }
  assert.equal(focused, id);
}

test("public landing and crawl signals are available without JavaScript", async (t) => {
  const browser = await puppeteer.launch({
    executablePath: process.env.CHROMIUM_PATH,
    headless: true,
    args: ["--no-sandbox"],
  });
  t.after(() => browser.close());
  const page = await browser.newPage();
  await page.setJavaScriptEnabled(false);
  await page.setRequestInterception(true);
  page.on("request", (request) => {
    if (request.url().startsWith("file:")) void request.continue();
    else void request.abort();
  });

  await renderLocalPage(page, "index.html");
  assert.match(await page.title(), /authentication for web and native apps/i);
  const landing = await page.evaluate(() => ({
    headings: Array.from(document.querySelectorAll("h1"), (heading) => heading.textContent.trim()),
    canonical: document.querySelector('link[rel="canonical"]')?.getAttribute("href"),
    description: document.querySelector('meta[name="description"]')?.getAttribute("content"),
    socialURL: document.querySelector('meta[property="og:url"]')?.getAttribute("content"),
    application: JSON.parse(document.querySelector('script[type="application/ld+json"]').textContent),
    heroFigures: document.querySelectorAll(".hero figure").length,
    heroArt: Array.from(document.querySelectorAll(".hero .hero-art"), (art) => ({
      hidden: art.getAttribute("aria-hidden"),
      controls: art.querySelectorAll("a, button, input, select, textarea, [tabindex]").length,
    })),
    capabilityIcons: Array.from(document.querySelectorAll("#features article"), (card) =>
      card.querySelector("svg.capability-icon")?.getAttribute("aria-hidden"),
    ),
    brand: (() => {
      const brand = document.querySelector('#site-header [slot="brand"]');
      return { tag: brand.tagName, text: brand.textContent.trim(), mark: brand.querySelector("svg.brand-mark")?.getAttribute("aria-hidden") };
    })(),
    eyebrow: document.querySelector(".hero .eyebrow").textContent.trim(),
    faq: document.getElementById("faq-title").textContent.trim(),
    signInRedirect: document.querySelector("mpr-header#site-header")?.getAttribute("sign-in-redirect-url"),
    consoleMenu: JSON.parse(document.querySelector("#site-header mpr-user").getAttribute("menu-items")),
    themes: JSON.parse(document.querySelector("mpr-footer#site-footer").getAttribute("theme-control")),
    projects: JSON.parse(document.querySelector("mpr-footer#site-footer").getAttribute("menu")).sections[0].links.length,
    fallbackProjects: document.querySelectorAll("#site-footer .site-projects a[href]").length,
    links: Array.from(document.querySelectorAll("main a[href]"), (link) => link.getAttribute("href")),
    code: document.querySelector("main pre code").textContent.trim(),
  }));
  assert.equal(landing.headings.length, 1);
  assert.match(landing.headings[0], /authentication/i);
  assert.match(landing.description, /Google, Apple, GitHub, or email and password/);
  assert.equal(landing.canonical, `${publicOrigin}/`);
  assert.equal(landing.socialURL, landing.canonical);
  assert.equal(landing.application.url, landing.canonical);
  assert.equal(landing.application.name, "TAuth");
  assert.equal(landing.heroFigures, 0);
  assert.deepEqual(landing.heroArt, [{ hidden: "true", controls: 0 }]);
  assert.deepEqual(landing.capabilityIcons, ["true", "true", "true", "true"]);
  assert.deepEqual(landing.brand, { tag: "SPAN", text: "TAuth", mark: "true" });
  assert.doesNotMatch(`${await page.title()} ${landing.description} ${landing.eyebrow}`, /self-host/i);
  assert.equal(landing.faq, "FAQ");
  assert.equal(landing.signInRedirect, "/app/");
  assert.deepEqual(landing.consoleMenu, [{ label: "Tenant console", href: "/app/" }]);
  assert.equal(landing.themes.kind, "quadrant");
  assert.deepEqual(Object.values(landing.themes.choices).sort(), ["default-dark", "default-light", "forest-dark", "sunrise-light"]);
  assert.ok(landing.projects > 0);
  assert.equal(landing.fallbackProjects, landing.projects);
  assert.ok(landing.links.includes("/app/"));
  assert.ok(landing.links.includes("/usage.html"));
  assert.match(landing.code, /src="https:\/\/tauth\.mprlab\.com\/tauth\.js"/);
  assert.match(landing.code, /initAuthClient\(/);

  await page.keyboard.press("Tab");
  assert.equal(await page.evaluate(() => document.activeElement.getAttribute("href")), "#main");
  await page.keyboard.press("Enter");
  assert.equal(new URL(page.url()).hash, "#main");
  await waitForFocus(page, "main");
  for (const width of [320, 861, 1440]) {
    await page.setViewport({ width, height: 900 });
    const layout = await page.evaluate(() => ({
      viewport: innerWidth,
      content: document.documentElement.scrollWidth,
    }));
    assert.equal(layout.content, layout.viewport, `horizontal overflow at ${width}px`);
  }

  const [robots, sitemap] = await Promise.all([
    fs.readFile(path.join(docs, "robots.txt"), "utf8"),
    fs.readFile(path.join(docs, "sitemap.xml"), "utf8"),
  ]);
  assert.ok(robots.split(/\r?\n/).includes(`Sitemap: ${publicOrigin}/sitemap.xml`));
  const urls = await page.evaluate((xml) => {
    const document = new DOMParser().parseFromString(xml, "application/xml");
    return Array.from(document.querySelectorAll("urlset > url > loc"), (url) => url.textContent);
  }, sitemap);
  assert.deepEqual(urls, [`${publicOrigin}/`, `${publicOrigin}/usage.html`]);

  await renderLocalPage(page, "usage.html");
  assert.equal(await page.$eval('link[rel="canonical"]', (node) => node.getAttribute("href")), urls[1]);
  assert.ok(await page.$('#site-header a[href="/"]'), "the guide links back to the canonical home");
  const guide = await page.evaluate(() => ({
    headings: Array.from(document.querySelectorAll("main h1"), (heading) => heading.textContent.trim()),
    command: document.querySelector("#quickstart pre code")?.textContent.trim(),
    topics: Array.from(document.querySelectorAll("#integration-guides a[href]"), (link) => new URL(link.href).hash),
    complete: document.querySelector('#reference a[href="/usage.md"]')?.textContent.trim(),
    text: document.querySelector("main").innerText,
  }));
  assert.deepEqual(guide.headings, ["TAuth integration guide"]);
  assert.match(guide.command, /initAuthClient\(/);
  assert.doesNotMatch(guide.text, /localhost/);
  for (const topic of [
    "#4-recommended-integration-tauthjs",
    "#53-native-installed-app-google-acquisition",
    "#54-sign-in-with-apple",
    "#55-emailpassword-accounts",
    "#56-oauth-resource-authorization",
    "#68-validating-sessions-from-other-go-services",
  ]) {
    assert.ok(guide.topics.includes(topic), `missing crawlable guide for ${topic}`);
  }
  assert.equal(guide.complete, "Markdown source");
  assert.doesNotMatch(guide.text, /loading/i);

  await page.setJavaScriptEnabled(true);
  await renderLocalPage(page, "usage.html");
  await page.waitForFunction(() => document.querySelector("[data-reference-status]")?.textContent.includes("could not load"));
  assert.equal(await page.$eval("main h1", (heading) => heading.textContent.trim()), guide.headings[0]);
  assert.equal(await page.$eval('#reference a[href="/usage.md"]', (link) => link.textContent.trim()), guide.complete);
});
