// Run after npm run build. The UI receives only the same projected data as the native bridge.
import test from "node:test";
import { strict as assert } from "node:assert";
import { createRequire } from "node:module";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
const { chromium } = createRequire(import.meta.url)("playwright");
test("desktop review, independent ownership, dark Chinese and stale status", async (t) => {
  const server = createServer((req, res) => {
    const path = req.url === "/" ? "index.html" : req.url.slice(1);
    if (!["index.html", "app.css", "logo.svg", "app.js"].includes(path)) {
      res.writeHead(404).end();
      return;
    }
    res.setHeader(
      "content-type",
      {
        js: "text/javascript",
        html: "text/html",
        css: "text/css",
        svg: "image/svg+xml",
      }[path.split(".")[1]],
    );
    res.end(readFileSync(new URL("../dist/" + path, import.meta.url)));
  });
  await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
  t.after(() => server.close());
  const browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH,
    headless: true,
  });
  t.after(() => browser.close());
  const page = await browser.newPage({
    viewport: { width: 1160, height: 750 },
    locale: "en-US",
  });
  page.setDefaultTimeout(30000);
  const errors = [];
  page.on("pageerror", (e) => {
    console.error(e);
    errors.push(e.message);
  });
  await page.addInitScript(() => {
    window.fake = {
      owner: "none",
      preferences: {
        language: "en",
        theme: "auto",
        selected: "",
        device: "desktop-demo",
      },
      profiles: [],
    };
    window.calls = [];
    window.__TAURI__ = {
      core: {
        invoke: async (_, { action: a }) => {
          window.calls.push(a.type);
          if (a.type === "status") return structuredClone(window.fake);
          if (a.type === "setup")
            return {
              token: "demo",
              listeners: 1,
              subscriptions: 0,
              nodes: 0,
              name: "Direct",
              peers: [],
            };
          if (a.type === "save") {
            window.fake.profiles = [{ id: "demo", name: "Direct" }];
            window.fake.preferences.selected = a.token;
          }
          if (a.type === "attach") window.fake.owner = "external";
          if (a.type === "preferences")
            Object.assign(window.fake.preferences, a);
        },
      },
      event: { listen() {} },
    };
  });
  await page.goto("http://127.0.0.1:" + server.address().port);
  const btn = (name) => page.getByRole("button", { name, exact: true });
  await btn("Set up direct profile").click();
  assert.equal(await btn("Save and select").isDisabled(), true);
  await page.getByRole("checkbox").check();
  await btn("Save and select").click();
  await btn("Start local service").waitFor();
  await page.evaluate(() =>
    Object.assign(window.fake, {
      endpoint: "/run/example.sock",
      source: "/etc/example",
      ready: true,
      connected: true,
      paths: 2,
      sessions: 1,
      streams: 4,
      targets: 3,
      freshness: "fresh",
      listeners: {
        items: [
          {
            kind: "mixed",
            bind: "127.0.0.1:7890",
            state: "available",
            freshness: "fresh",
          },
        ],
      },
      owner_scope: "unsupported",
    }),
  );
  await btn("Refresh").click();
  await btn("Attach read-only").click();
  await btn("Detach").waitFor();
  assert.equal(await btn("Enable").count(), 0);
  await btn("Settings").click();
  await page.getByRole("combobox").first().selectOption("zh");
  await page.getByRole("combobox").last().selectOption("dark");
  await btn("Save").click();
  await btn("概览").click();
  await btn("断开管理连接").waitFor();
  if (process.env.PC_SCREENSHOT)
    await page.screenshot({ path: process.env.PC_SCREENSHOT });
  await page.setViewportSize({ width: 390, height: 844 });
  assert.equal(
    await page.evaluate(() => document.documentElement.scrollWidth),
    390,
  );
  await page.evaluate(() =>
    Object.assign(window.fake, {
      unavailable: true,
      ready: undefined,
      connected: undefined,
      paths: undefined,
      listeners: undefined,
    }),
  );
  await btn("刷新").click();
  await page.locator(".hero h2").getByText("未知").waitFor();
  assert.equal(await page.getByText("127.0.0.1:7890").count(), 0);
  assert.equal(await page.evaluate(() => window.calls.includes("stop")), false);
  assert.deepEqual(errors, []);
});
