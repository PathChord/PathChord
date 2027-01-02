// Run after npm run build. The UI receives only the same projected data as the native bridge.
import test from "node:test";
import { strict as assert } from "node:assert";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const { chromium } = createRequire(import.meta.url)("playwright");
async function desktop(t, camera = "absent", clock = false) {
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
  await page.addInitScript((camera) => {
    delete window.BarcodeDetector;
    window.mediaRequests = 0;
    window.tracksStopped = 0;
    if (camera === "absent") {
      Object.defineProperty(navigator, "mediaDevices", { value: undefined });
    } else {
      navigator.mediaDevices.getUserMedia = async () => {
        window.mediaRequests++;
        if (camera === "denied")
          throw new DOMException("denied", "NotAllowedError");
        const canvas = document.createElement("canvas");
        canvas.width = 640;
        canvas.height = 480;
        const ctx = canvas.getContext("2d");
        const stream = canvas.captureStream(10);
        const paint = setInterval(() => ctx.fillRect(0, 0, 640, 480), 80);
        const track = stream.getVideoTracks()[0];
        const stop = track.stop.bind(track);
        track.stop = () => {
          clearInterval(paint);
          window.tracksStopped++;
          stop();
        };
        return stream;
      };
    }
    window.review = {
      token: "review-id",
      name: "office",
      listeners: 1,
      subscriptions: 0,
      nodes: 1,
      peers: [
        {
          name: "office",
          pin: "verified-server-key",
          endpoints: ["data.example:443"],
        },
      ],
      invitation: {
        origin: "https://pair.example",
        state: "issued",
        device: "desktop-demo",
        fingerprint: "local-key",
      },
    };
    window.receipt = [];
    window.failSubmit = false;

    window.fake = {
      owner: "none",
      preferences: {
        language: "en",
        theme: "auto",
        device: "desktop-demo",
      },
    };
    window.calls = [];
    window.__TAURI__ = {
      core: {
        invoke: async (cmd, args) => {
          if (cmd === "scan_qr") {
            window.calls.push(cmd);
            if (!(args instanceof ArrayBuffer) || !args.byteLength)
              throw "qrImage";
            if (camera === "idle") throw "noQr";
            if (camera === "late")
              await new Promise((resolve) => { window.finishScan = resolve; });
            if (window.importError) throw window.importError;
            return structuredClone(window.review);
          }
          const a = args.action;
          window.calls.push(a.type);
          if (a.type === "publicRequest") return JSON.stringify({v:1,kind:"request",ingressId:"desktop-demo",publicKey:"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"});
          if (a.type === "openProfile") return {rows: [],revision:"first"};
          if (a.type === "directoryStats") return {egresses:2,subscriptions:1,nodes:4,rules:8,listeners:1,dns:1};
          if (a.type === "status") return structuredClone(window.fake);
          if (a.type === "reviewProxy") return structuredClone(window.proxy);
          if (a.type === "proxy") window.mutation = a;
          if (["card", "qr", "import", "cardFile"].includes(a.type)) {
            if (window.importError) throw window.importError;
            return structuredClone(window.review);
          }
          if (a.type === "submitInvitation" || a.type === "checkInvitation") {
            if (a.token !== window.review.token || Object.keys(a).length !== 2)
              throw "conflict";
            const state =
              a.type === "submitInvitation"
                ? window.failSubmit
                  ? "exchange"
                  : "pending"
                : window.receipt.shift();
            if (state === "exchange") throw "exchange";
            window.review.invitation.state = state;
            return structuredClone(window.review);
          }
          if (a.type === "attach") window.fake.owner = "external";
          if (a.type === "mcpCertificate") return "PUBLIC CERTIFICATE";
          if (a.type === "generateMcpCertificate") window.fake.mcpCertificateAvailable = true;
          if (a.type === "remoteMcp") {
            window.fake.remoteMcp = a.address ? {
              url: "https://" + a.address + "/mcp", running: true, clients: [],
              loopbackReadOnly: a.address === "127.0.0.1:9843",
            } : null;
          }
          if (a.type === "issueMcp") {
            window.fake.remoteMcp.clients = [{id:"test-client", write:a.write}];
            return {token:"one-time-test-token"};
          }
          if (a.type === "revokeMcp") window.fake.remoteMcp.clients = [];
          if (a.type === "localGrant") window.fake.management.local = a.access;
          if (a.type === "reviewMcp") window.fake.management.reviews = [];
          if (a.type === "setMcp") {
            window.fake.preferences.mcp = a.enabled;
            window.fake.mcpConfig = a.enabled ? { mcpServers: {} } : null;
          }
          if (a.type === "preferences")
            Object.assign(window.fake.preferences, a);
        },
      },
      event: { listen() {} },
    };
  }, camera);
  if (clock) await page.clock.install();
  // Intercept the entire origin. Tests need neither an HTTP listener nor external requests.
  await page.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    const asset = url.pathname === "/" ? "index.html" : url.pathname.slice(1);
    if (url.origin !== "https://desktop.invalid" ||
        !["index.html", "app.css", "logo.svg", "app.js", "editor.js", "sync.js"].includes(asset)) {
      return route.abort();
    }
    const type = {js:"text/javascript",html:"text/html",css:"text/css",svg:"image/svg+xml"};
    await route.fulfill({
      contentType: type[asset.split(".").at(-1)],
      body: readFileSync(new URL("../dist/" + asset, import.meta.url)),
    });
  });
  await page.goto("https://desktop.invalid/");
  const btn = (name) => page.getByRole("button", { name, exact: true });
  t.after(() => assert.deepEqual(errors, []));
  return { btn, page };
}
test("desktop review, independent ownership, dark Chinese and stale status", async (t) => {
  const { btn, page } = await desktop(t);
  assert.equal(await btn("Profiles").count(), 0);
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
  await page.getByText("About PathChord").waitFor();
  const version = await page.locator("html").getAttribute("data-version");
  assert.match(version, /^\d+\.\d+\.\d+/);
  await page.getByText(version, { exact: true }).waitFor();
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
});

test("invitation review works without camera and never submits or saves implicitly", async (t) => {
  const { btn, page } = await desktop(t);
  await btn("Egress").click();
  await page.getByText("QR code options").click();
  assert.equal(await btn("Scan with camera").count(), 0);
  await btn("Open QR image").click();
  const dialog = page.getByRole("dialog");
  for (const value of [
    "https://pair.example",
    "desktop-demo",
    "local-key",
    "verified-server-key",
    "data.example:443",
  ]) {
    await dialog.getByText(value, { exact: true }).waitFor();
  }
  assert.ok(await btn("Submit request").isDisabled());
  assert.equal(
    await page.evaluate(() => window.calls.includes("submitInvitation")),
    false,
  );
  await page.keyboard.press("Escape");
  await page.waitForFunction(() => window.calls.includes("discard"));
  assert.equal(await dialog.count(), 0);
  await btn("Paste card or invitation").click();
  const input = dialog.getByLabel("JSON");
  await input.fill("private sample");
  assert.equal(await input.getAttribute("type"), "password");
  await btn("Review").click();
  await dialog.getByRole("checkbox").check();
  assert.equal(await input.count(), 0);
  await btn("Submit request").click();
  await btn("Check approval").waitFor();
  assert.equal(await btn("Add Egress").count(), 0);
  assert.equal(await dialog.getByRole("checkbox").count(), 0);
  assert.equal(
    await page.evaluate(() => window.calls.includes("checkInvitation")),
    false,
  );
  await page.evaluate(() => {
    window.receipt = ["exchange", "pending", "approved"];
  });
  await btn("Check approval").click();
  await dialog
    .getByRole("alert")
    .getByText(/Could not check approval/)
    .waitFor();
  await btn("Check approval").click();
  await dialog.getByText(/Waiting for administrator/).waitFor();
  await btn("Check approval").click();
  await btn("Add Egress").waitFor();
  assert.equal(await page.evaluate(() => window.calls.includes("save")), false);
  await btn("Add Egress").click();
  await page.waitForFunction(() => window.calls.includes("save"));
  assert.deepEqual(
    await page.evaluate(() =>
      window.calls.filter((s) =>
        ["submitInvitation", "checkInvitation", "save", "discard"].includes(s),
      ),
    ),
    [
      "discard",
      "submitInvitation",
      "checkInvitation",
      "checkInvitation",
      "checkInvitation",
      "save",
    ],
  );
  assert.ok(
    !(await page.evaluate(
      () =>
        document.body.innerHTML.includes("private sample") ||
        localStorage.length > 0 ||
        sessionStorage.length > 0,
    )),
  );
});

test("denied camera falls back to native picker and rejected invitations never save", async (t) => {
  const { btn, page } = await desktop(t, "denied");
  await btn("Egress").click();
  assert.equal(await page.evaluate(() => window.mediaRequests), 0);
  await page.getByText("QR code options").click();
  await btn("Scan with camera").click();
  await page.getByText(/Cannot scan with this camera/).waitFor();
  for (const [state, hint] of [
    ["rejected", "rejected this request"],
    ["expired", "invitation expired"],
    ["cancelled", "cancelled the invitation"],
  ]) {
    await page.evaluate((s) => {
      window.review.invitation.state = "issued";
      window.receipt = [s];
    }, state);
    await btn("Open card or invitation").click();
    await page.getByRole("checkbox").check();
    await btn("Submit request").click();
    await btn("Check approval").click();
    await page.getByText(new RegExp(hint)).waitFor();
    assert.equal(await btn("Add Egress").count(), 0);
    await btn("Close").click();
  }
  assert.equal(await page.evaluate(() => window.calls.includes("save")), false);
  assert.equal(
    await page.evaluate(
      () => window.calls.filter((s) => s === "discard").length,
    ),
    3,
  );
});

test("camera closes before review and uncertain submit is never retried automatically", async (t) => {
  const { btn, page } = await desktop(t, "read");
  await btn("Egress").click();
  await page.getByText("QR code options").click();
  await btn("Scan with camera").click();
  await btn("Submit request").waitFor();
  assert.equal(await page.evaluate(() => window.tracksStopped), 1);
  await page.evaluate(() => {
    window.failSubmit = true;
  });
  await page.getByRole("checkbox").check();
  await btn("Submit request").click();
  await page.getByText(/Submission could not be confirmed/).waitFor();
  assert.equal(await btn("Submit request").count(), 0);
  assert.equal(await btn("Check approval").count(), 0);
  await btn("Close").click();
  await page.evaluate(() => {
    window.importError = "pin";
  });
  await btn("Open QR image").click();
  await page.getByText(/Conflicting Egress fingerprint/).waitFor();
  assert.equal(
    await page.evaluate(
      () => window.calls.filter((s) => s === "submitInvitation").length,
    ),
    1,
  );
});

test("camera cancellation releases capture and leaves import available", async (t) => {
  const { btn, page } = await desktop(t, "idle");
  await btn("Egress").click();
  await page.getByText("QR code options").click();
  await btn("Scan with camera").click();
  await page.getByText(/Looking for a QR code/).waitFor();
  await page.keyboard.press("Escape");
  assert.equal(await page.evaluate(() => window.tracksStopped), 1);
  assert.equal(await page.evaluate(() => window.calls.includes("card")), false);
  await btn("Open QR image").click();
  await btn("Cancel").click();
  assert.equal(
    await page.evaluate(() => window.calls.includes("discard")),
    true,
  );
});

test("Windows checks ownership on demand and gates the proxy mutation", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    Object.assign(window.fake, {
      owner: "desktop",
      owner_scope: "unchecked",
      enabled: false,
      generation: 4,
      listeners: {
        items: [
          {
            id: "local",
            kind: "mixed",
            bind: "127.0.0.1:7890",
            state: "available",
            freshness: "fresh",
          },
        ],
      },
    });
    window.proxy = {
      owner_scope: "mismatch",
      activation_available: false,
      enabled: false,
    };
  });
  await btn("Refresh").click();
  await btn("Check settings").waitFor();
  assert.equal(
    await page.evaluate(() => window.calls.includes("reviewProxy")),
    false,
  );
  await btn("Check settings").click();
  await page.waitForFunction(
    () => document.getElementById("notice").textContent.length > 0,
  );
  assert.equal(await page.getByRole("dialog").count(), 0);
  await page.evaluate(() => {
    window.proxy = {
      owner_scope: "interactive_user",
      activation_available: true,
      enabled: false,
    };
  });
  await btn("Check settings").click();
  await btn("Enable").waitFor();
  assert.equal(
    await page.evaluate(() => window.calls.includes("proxy")),
    false,
  );
  await btn("Enable").click();
  await page.waitForFunction(() => window.mutation !== undefined);
  assert.deepEqual(await page.evaluate(() => window.mutation), {
    type: "proxy",
    enabled: true,
    id: "local",
    generation: 4,
  });
});

test("automatic status polling preserves startup errors until explicit refresh", async (t) => {
  const { btn, page } = await desktop(t, "absent", true);
  await page.evaluate(() => {
    const core = window.__TAURI__.core;
    const invoke = core.invoke;
    core.invoke = async (command, args) => {
      if (args.action.type === "start") throw "startup";
      return invoke(command, args);
    };
  });
  await btn("Refresh").click();
  await btn("Start local service").click();
  const notice = page.locator("#notice");
  await notice.getByText(/Startup failed/).waitFor();
  const calls = () => page.evaluate(() => window.calls.filter(c => c === "status").length);
  const before = await calls();
  await page.clock.fastForward(6000);
  assert.ok((await calls()) > before);
  assert.match(await notice.innerText(), /Startup failed/);
  await btn("Refresh").click();
  assert.equal(await notice.innerText(), "");
});

async function pasteScreenshot(page, size = 100) {
  await page.evaluate((size) => {
    const data = new DataTransfer();
    data.items.add(new File([new Uint8Array(size)], "screen.png", { type: "image/png" }));
    document.activeElement.dispatchEvent(new ClipboardEvent("paste", {
      clipboardData: data, bubbles: true, cancelable: true,
    }));
  }, size);
}

test("pasted screenshots use native review only on Egress and never request a camera", async (t) => {
  const { btn, page } = await desktop(t);
  await btn("Egress").waitFor();
  await pasteScreenshot(page);
  await btn("Egress").click();
  await btn("Paste card or invitation").waitFor();
  assert.equal(await btn("Open QR image").count(), 0);
  await pasteScreenshot(page);
  await btn("Submit request").waitFor();
  assert.equal(await btn("Submit request").isDisabled(), true);
  await pasteScreenshot(page);
  await btn("Cancel").click();
  await btn("Paste card or invitation").click();
  await pasteScreenshot(page);
  await btn("Submit request").waitFor();
  assert.deepEqual(await page.evaluate(() => [
    window.calls.filter((c) => c === "scan_qr").length, window.mediaRequests,
    window.calls.includes("submitInvitation"), window.calls.includes("save"),
  ]), [2, 0, false, false]);
});

test("large and ambiguous screenshots never enter review", async (t) => {
  const { btn, page } = await desktop(t);
  await btn("Egress").click();
  await btn("Paste card or invitation").waitFor();
  await pasteScreenshot(page, 8388609);
  await page.getByText(/8 MiB/).waitFor();
  assert.equal(await page.evaluate(() => window.calls.includes("scan_qr")), false);
  await page.evaluate(() => { window.importError = "multipleQr"; });
  await pasteScreenshot(page);
  await page.getByText(/Show only one QR code/).waitFor();
  assert.equal(await page.getByRole("dialog").count(), 0);
});

test("cancel discards a late native camera review", async (t) => {
  const { btn, page } = await desktop(t, "late");
  await btn("Egress").click();
  await page.getByText("QR code options").click();
  await btn("Scan with camera").click();
  await page.waitForFunction(() => window.finishScan !== undefined);
  await btn("Cancel").click();
  await page.evaluate(() => window.finishScan());
  await page.waitForFunction(() => window.calls.includes("discard"));
  assert.equal(await page.getByRole("dialog").count(), 0);
  assert.equal(await page.evaluate(() => window.tracksStopped), 1);
});

test("request JSON can be copied without opening QR options", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => {
    navigator.clipboard.writeText = async (text) => { window.copied = text; };
  });
  await btn("Egress").click();
  await btn("Copy request JSON").click();
  await page.getByText("Copied", { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => JSON.parse(window.copied).ingressId), "desktop-demo");
  assert.equal(await page.evaluate(() => window.calls.includes("identity")), false);
  assert.equal(await btn("Show request QR").count(), 1);
});

test("profile forms and YAML share one draft and require reviewed save", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    window.fake.owner = "desktop";
    const original = window.__TAURI__.core.invoke;
    const rows = [
      {
        apiVersion: "pathchord.io/v1",
        kind: "Listener",
        metadata: { name: "local-mixed" },
        spec: {
          type: "mixed",
          bind: "127.0.0.1:7890",
          protocols: ["tcp", "udp"],
          authentication: "disabled",
        },
      },
      {
        apiVersion: "pathchord.io/v1",
        kind: "DNSPolicy",
        metadata: { name: "dns" },
        spec: { local: { servers: ["9.9.9.9:53"] } },
      },
    ];
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return { revision: "key", rows: structuredClone(rows) };
      if (["parseProfile", "checkProfile"].includes(a.type)) {
        if (a.draft === "bad") return { error: "invalid", location: [1, 2] };
        const next =
          typeof a.draft === "string" ? JSON.parse(a.draft) : a.draft;
        return {
          rows: next,
          yaml: JSON.stringify(next, null, 2),
          peers: window.review.peers,
        };
      }
      if (a.type === "applyProfile") {
        if (!window.retry) {
          window.retry = true;
          throw "restored";
        }
        window.applied = a;
        return;
      }
      return original(cmd, args);
    };
  });
  await btn("Configuration").click();
  await btn("Advanced settings").click();
  await page.getByLabel("bind", { exact: true }).fill("127.0.0.1:8877");
  await page.getByLabel("Executable path").check();
  await page.getByLabel("Executable path").uncheck();
  await btn("+ Add subscription").click();
  await page
    .getByLabel("url", { exact: true })
    .fill("https://provider.example/private");
  await btn("Advanced YAML").click();
  const editor = page.getByLabel("Settings YAML");
  const draft = await editor.inputValue();
  assert.match(draft, /8877/);
  assert.doesNotMatch(draft, /processMetadata/);
  await editor.fill("bad");
  await btn("Visual editor").click();
  await page.getByText(/YAML · 1:2/).waitFor();
  assert.equal(await editor.inputValue(), "bad");
  await editor.fill(draft.replace("8877", "9090"));
  await btn("Format").click();
  await btn("Visual editor").click();
  await btn("Listeners · local-mixed").click();
  assert.equal(
    await page.getByLabel("bind", { exact: true }).inputValue(),
    "127.0.0.1:9090",
  );
  await btn("Validate").click();
  await page.getByText("Settings validated.").waitFor();
  for (const retry of [false, true]) {
    await btn("Review changes").click();
    await page.getByRole("dialog").waitFor();
    assert.doesNotMatch(
      await page.getByRole("dialog").innerText(),
      /provider.example/,
    );
    assert.equal(await btn("Save and restart").isDisabled(), true);
    await page.getByRole("dialog").getByRole("checkbox").check();
    await btn("Save and restart").click();
    if (!retry)
      await page.getByText(/Previous configuration restored/).waitFor();
  }
  await btn("Advanced settings").waitFor();
  const saved = await page.evaluate(() => window.applied);
  assert.equal(saved.revision, "key");
  assert.equal(saved.running, true);
  assert.deepEqual(JSON.parse(saved.yaml)[1].spec.local.servers, [
    "9.9.9.9:53",
  ]);
  await page.evaluate(() => {
    window.fake.owner = "external";
    window.fake.preferences.language = "zh";
  });
  await btn("Refresh").click();
  await btn("设置").waitFor();
  assert.equal(await btn("高级设置").count(), 0);
});

test("Chinese profile editor supports routing conditions and highlights YAML", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(
    (yaml) => {
      window.fake.preferences.language = "zh";
      const invoke = window.__TAURI__.core.invoke;
      window.__TAURI__.core.invoke = async (cmd, args) => {
        const a = args.action;
        if (a.type === "openProfile")
          return {
            revision: "one",
            rows: [
              {
                kind: "Listener",
                metadata: { name: "local-mixed" },
                spec: {
                  authentication: "disabled",
                  bind: "127.0.0.1:7890",
                  platform: "any",
                  protocols: ["tcp", "udp"],
                  type: "mixed",
                },
              },
              {
                kind: "DNSPolicy",
                metadata: { name: "dns" },
                spec: { defaultRoute: "local" },
              },
              {
                kind: "FallbackPolicy",
                metadata: { name: "fallback" },
                spec: { action: "direct" },
              },
            ],
          };
        if (a.type === "parseProfile") {
          window.structuredDraft = a.draft;
          return { rows: a.draft, yaml };
        }
        return invoke(cmd, args);
      };
    },
    readFileSync(
      new URL("../../examples/ingress-direct.yaml", import.meta.url),
      "utf8",
    ),
  );
  await btn("Configuration").click();
  await btn("高级设置").click();
  await page.getByLabel("监听地址与端口").waitFor();
  if (process.env.EDITOR_SCREENSHOT)
    await page.screenshot({
      path: process.env.EDITOR_SCREENSHOT,
      fullPage: true,
    });
  const executable = page.getByLabel("进程路径", { exact: true });
  assert.equal(await executable.isChecked(), false);
  await executable.check();
  await page.getByLabel("用户组").check();
  await executable.uncheck();
  await btn("下一步 · 配置路由").click();
  await page.getByLabel("规则类型").selectOption("ProxyRule");
  await page.getByLabel("匹配字段").selectOption("targetPorts");
  assert.equal(await page.getByLabel("匹配全部").count(), 0);
  await btn("移除条件 · 目标端口").click();
  assert.equal(await page.getByLabel("匹配全部").isChecked(), false);
  await page.getByLabel("匹配字段").selectOption("targetPorts");
  await page.getByLabel("目标端口", { exact: true }).fill("443, 8443");
  await page.getByLabel("匹配字段").selectOption("protocols");
  await page.getByLabel("UDP").check();
  await btn("高级 YAML").click();
  await page.locator(".yaml-input b").first().waitFor();
  assert.deepEqual(
    await page.evaluate(() => window.structuredDraft.at(-1).spec.match),
    { targetPorts: [443, 8443], protocols: ["tcp", "udp"] },
  );
  assert.deepEqual(
    await page.evaluate(() => window.structuredDraft[0].spec.processMetadata),
    { group: true },
  );
  await page.setViewportSize({ width: 760, height: 660 });
  assert.equal(
    await page.evaluate(
      () => document.documentElement.scrollWidth <= innerWidth,
    ),
    true,
  );
});

test("traffic, preference and link controls respect live ownership", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => {
    Object.assign(window.fake, {
      owner: "desktop",
      platform: "linux",
      generation: 7,
      interfaces: ["eth0", "wlan0"],
      payload: { up: 1024, down: 2048 },
      uptime: 10,
    });
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "inventory")
        return {
          items:
            a.kind === "nodes"
              ? [
                  {
                    id: "fast",
                    name: "fast",
                    generation: 7,
                    protocol: "http",
                    "observed.state": "up",
                    "observed.rtt_ms": 11,
                    eligible: true,
                  },
                  {
                    id: "dead",
                    name: "dead",
                    protocol: "socks5",
                    "observed.state": "down",
                    eligible: false,
                  },
                ]
              : [],
        };
      if (a.type === "payload")
        return {
          items: [
            {
              id: 1,
              listener: "proxy",
              protocol: "tcp",
              route: "Proxy/fast",
              up: 20,
              down: 80,
            },
          ],
          hits: { "ProxyRule/office": 2 },
        };
      if (["prefer", "probe", "setLinks"].includes(a.type)) {
        window.lastAction = a;
        return;
      }
      return invoke(cmd, args);
    };
  });
  await btn("Refresh").click();
  await page.locator(".rates").waitFor();
  await page.evaluate(() => {
    window.fake.payload.up += 1024;
  });
  await btn("Traffic").click();
  await page.getByText("Proxy/fast", { exact: true }).waitFor();
  await page.getByText("ProxyRule/office").waitFor();
  assert.match(await page.locator("strong.up").innerText(), /\/s/);
  await btn("Nodes").click();
  await page.getByLabel("Sort", { exact: true }).selectOption("latency");
  assert.equal(await page.locator(".line strong").first().innerText(), "fast");
  if (process.env.NODES_SCREENSHOT)
    await page.screenshot({
      path: process.env.NODES_SCREENSHOT,
      fullPage: true,
    });
  await page.getByRole("searchbox").fill("dead");
  assert.equal(await btn("Prefer").isDisabled(), true);
  await page.getByRole("searchbox").fill("fast");
  await btn("Prefer").click();
  assert.deepEqual(await page.evaluate(() => window.lastAction), {
    type: "prefer",
    id: "fast",
    generation: 7,
  });
  await btn("Probe nodes").click();
  await page.getByText(/Probe queued/).waitFor();
  await btn("Settings").click();
  assert.equal(
    await page.getByLabel("Network mode", { exact: true }).isDisabled(),
    true,
  );
  await page.evaluate(() => {
    window.fake.owner = "none";
  });
  await btn("Refresh").click();
  await page
    .getByLabel("Network mode", { exact: true })
    .selectOption("aggregate");
  await page.getByLabel("Primary", { exact: true }).selectOption("eth0");
  await page.getByLabel("Secondary", { exact: true }).selectOption("wlan0");
  if (process.env.LINKS_SCREENSHOT)
    await page.screenshot({
      path: process.env.LINKS_SCREENSHOT,
      fullPage: true,
    });
  await btn("Save network mode").click();
  await btn("Confirm").click();
  assert.deepEqual(await page.evaluate(() => window.lastAction.links), {
    mode: "aggregate",
    primary: "eth0",
    secondary: "wlan0",
  });
  await page.evaluate(() => (window.fake.owner = "external"));
  await btn("Nodes").click();
  await page.getByRole("searchbox").waitFor();
  assert.equal(await btn("Prefer").count(), 0);
  assert.equal(await btn("Probe nodes").count(), 0);
});

test("visual routing maintains rule order, disabled copies and picked conditions", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    window.fake.platform = "linux";
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "rules") return { yaml: "", revision: "1" };
      if (a.type === "openProfile")
        return {
          revision: "1",
          rows: [
            {
              kind: "Listener",
              metadata: { name: "local" },
              spec: { type: "mixed" },
            },
            {
              kind: "ProxyRule",
              metadata: { name: "test" },
              spec: { order: 10, catchAll: true, select: "any" },
            },
          ],
        };
      if (a.type === "pickProcess") return "/usr/bin/client";
      if (a.type === "pickGeo") return "../geo-test.dat";
      if (a.type === "parseProfile") {
        window.edited = a.draft;
        return { rows: a.draft, yaml: "kind: Listener" };
      }
      return invoke(cmd, args);
    };
  });
  await btn("Routes").click();
  await btn("Duplicate").click();
  await btn("Up").click();
  await page.getByLabel("Rule enabled").check();
  await page.getByLabel("Match field").selectOption("processExecutables");
  if (process.env.ROUTES_SCREENSHOT)
    await page.screenshot({
      path: process.env.ROUTES_SCREENSHOT,
      fullPage: true,
    });
  await page.getByLabel("Rule enabled").uncheck();
  assert.equal(await btn("1 · Resources").isVisible(),false);
  await btn("Full settings YAML").click();
  await page.getByLabel("Settings YAML").waitFor();
  const rows = await page.evaluate(() => window.edited);
  assert.equal(rows[0].kind, "Listener");
  assert.equal(rows[1].desktopDisabled, true);
  assert.equal(rows[1].spec.order, 10);
  assert.equal(rows[2].spec.order, 20);
  assert.deepEqual(rows[1].spec.match.processExecutables, ["/usr/bin/client"]);
  assert.equal(rows.length,3);
});

test("TUN capture needs fresh session consent and a physical interface", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    Object.assign(window.fake, {
      platform: "windows",
      interfaces: ["Ethernet", "PathChord"],
      networkAdmin: true,
      hasTun: true,
      captureRevision: "original",
    });
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      if (args.action.type === "startCapture") {
        window.startCapture = args.action;
        return;
      }
      return invoke(cmd, args);
    };
  });
  await btn("Refresh").click();
  await btn("Start local service").click();
  const check = page.getByRole("dialog").getByRole("checkbox");
  assert.equal(await check.isChecked(), false);
  await check.check();
  assert.equal(await btn("Start").isDisabled(), true);
  await page.getByLabel("Physical uplink").selectOption("Ethernet");
  if (process.env.TUN_SCREENSHOT)
    await page.screenshot({path:process.env.TUN_SCREENSHOT});
  await btn("Cancel").click();
  assert.equal(await page.evaluate(() => window.startCapture), undefined);
  await btn("Start local service").click();
  assert.equal(await check.isChecked(), false);
  await check.check();
  await page.getByLabel("Physical uplink").selectOption("Ethernet");
  await btn("Start").click();
  assert.deepEqual(await page.evaluate(() => window.startCapture), {
    type: "startCapture",
    interface: "Ethernet",
    revision: "original",
  });
});

test("geodata downloads offer V2Fly mirrors, retry and keep URLs out of drafts", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    window.downloads = [];
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "rules") return { yaml: "", revision: "r" };
      if (a.type === "openProfile") return { revision: "r", rows: [] };
      if (a.type === "downloadGeo") {
        window.downloads.push(a);
        if (window.downloads.length === 1) throw "geoDownload";
        return a.site ? "../geo-site.dat" : "../geo-ip.dat";
      }
      if (a.type === "parseProfile") {
        window.edited = a.draft;
        return { rows: a.draft, yaml: "kind: GeoSiteDatabase" };
      }
      return invoke(cmd, args);
    };
  });
  await btn("Configuration").click();
  await btn("Advanced settings").click();
  const add = page.getByLabel("Resource type");
  const source = page.getByLabel("Download source");
  const url = page.getByLabel("Download URL");
  await add.selectOption("GeoSiteDatabase");
  assert.equal(await url.inputValue(), "https://github.com/v2fly/domain-list-community/releases/latest/download/dlc.dat");
  assert.equal(await source.locator("option").count(), 7);
  await source.selectOption({ label: "jsDelivr · Fastly" });
  await btn("Download").click();
  await page.getByText(/Download failed/).waitFor();
  await source.selectOption({ label: "jsDelivr · Gcore" });
  await btn("Download").click();
  await add.selectOption("GeoIpDatabase");
  await source.selectOption({ label: "GitHub Raw" });
  assert.equal(await url.inputValue(), "https://raw.githubusercontent.com/v2fly/geoip/release/geoip.dat");
  await source.selectOption({ label: "Custom HTTPS URL" });
  await url.fill("http://cdn.example.org/geoip.dat");
  await btn("Download").click();
  await page.getByText(/public HTTPS/).waitFor();
  await url.fill("https://cdn.example.org/geoip.dat");
  await btn("Download").click();
  await btn("Advanced YAML").click();
  await page.getByLabel("Settings YAML").waitFor();
  const [requests, rows] = await page.evaluate(() => [window.downloads, window.edited]);
  assert.equal(requests.length, 3);
  assert.equal(requests[0].url, "https://fastly.jsdelivr.net/gh/v2fly/domain-list-community@release/dlc.dat");
  assert.equal(requests[2].revision, "r");
  assert.deepEqual(rows.map(r => r.spec), [{path:"../geo-site.dat"},{path:"../geo-ip.dat"}]);
});

test("prepare resources before choosing an Egress in the same routing draft", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile") return { revision: "v1", rows: [] };
      if (a.type === "parseProfile") return { rows: a.draft, yaml: JSON.stringify(a.draft) };
      return invoke(cmd, args);
    };
  });
  await btn("Configuration").click();
  await btn("Advanced settings").click();
  const name = page.getByLabel("Egress ID", { exact: true });
  const resource = page.getByLabel("Resource type");
  assert.equal(await resource.locator('option[value="ProxyRule"]').count(), 0);
  await btn("+ Add Egress").click();
  await name.fill("east");
  await btn("+ Add Egress").click();
  await name.fill("west");
  await btn("+ Add subscription").click();
  await page.getByLabel("url", { exact: true }).fill("https://provider.example/nodes");
  await btn("Next · Routing rules").click();
  assert.equal(await resource.count(), 0);
  await page.getByLabel("Rule type").selectOption("EgressRule");
  const exit = page.getByLabel("egressRef");
  assert.deepEqual(await exit.locator("option").allTextContents(), ["east", "west"]);
  await exit.selectOption("west");
  await btn("Previous · Resources").click();
  assert.equal(await page.getByLabel("url", { exact: true }).inputValue(), "https://provider.example/nodes");
  await btn("2 · Routing rules").click();
  assert.equal(await exit.inputValue(), "west");
  await btn("Advanced YAML").click();
  const rows = JSON.parse(await page.getByLabel("Settings YAML").inputValue());
  assert.equal(rows.filter(row => row.kind === "TrafficPolicy").length, 1);
  assert.equal(rows.at(-1).spec.egressRef, "west");
  assert.equal(rows.at(-2).kind, "Subscription");
});

test("local MCP requires opt-in and hides configuration on disable", async (t) => {
  const { btn } = await desktop(t);
  await btn("Settings").click();
  await btn("Enable MCP").waitFor();
  assert.equal(await btn("Copy MCP configuration").count(), 0);
  await btn("Enable MCP").click();
  await btn("Copy MCP configuration").waitFor();
  await btn("Disable MCP").click();
  await btn("Enable MCP").waitFor();
  assert.equal(await btn("Copy MCP configuration").count(), 0);
});

test("loopback MCP explains keyless status access and hides keys after review", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => { window.fake.directory = "/private"; });
  await btn("Refresh").click();
  await btn("Settings").click();
  assert.equal(await page.getByLabel("Listen address and port").inputValue(), "127.0.0.1:9843");
  await page.getByText(/On loopback, any local user/).waitFor();
  await btn("Generate certificate").click();
  await btn("View certificate").click();
  await page.getByText("PUBLIC CERTIFICATE",{exact:true}).waitFor();
  await btn("Cancel").click();
  assert.equal(await page.evaluate(() => window.calls.includes("remoteMcp")), false);
  await btn("Start Remote MCP").click();
  await page.getByText(/For additional permissions, send Authorization: Bearer/).waitFor();
  await btn("Download certificate").click();
  await page.waitForFunction(() => window.calls.includes("exportMcpCertificate"));
  await btn("New node management key").click();
  await btn("Authorize").click();
  await page.getByText("one-time-test-token").waitFor();
  await btn("Done").click();
  await btn("Revoke").waitFor();
  assert.equal(await page.getByText(/Invalid Date|one hour/).count(), 0);
  await page.getByText("one-time-test-token").waitFor({state:"detached"});
  await btn("Revoke").click();
  await page.getByText("test-client").waitFor({state:"detached"});
  await btn("Stop remote MCP").click();
  await btn("View certificate").waitFor();
  await btn("Start Remote MCP").waitFor();
  await btn("Enable MCP").waitFor();
});

test("non-loopback MCP requires a pre-shared key for every request", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => { window.fake.directory = "/private"; });
  await btn("Refresh").click();
  await btn("Settings").click();
  await page.getByLabel("Listen address and port").fill("192.168.1.100:9843");
  await btn("Start Remote MCP").click();
  await page.getByText(/Every request requires a pre-shared key/).waitFor();
  assert.equal(await page.getByText(/without a key/).count(), 0);
  await btn("New read-only key").waitFor();
});

test("custom local permissions and one-shot review stay in trusted settings", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => {
    window.fake.management = {
      scopes: ["status:read", "config:read", "config:apply"],
      reviews: [
        {
          id: "review",
          request: {
            client: "operator",
            operation: "commit_transaction",
            target: "local",
            description: { name: "<img src=invalid>" },
            expires: 2000000000,
          },
        },
      ],
    };
  });
  await btn("Refresh").click();
  await btn("Settings").click();
  await btn("Enable MCP").click();
  await btn("Local permissions").click();
  await page.setViewportSize({ width: 390, height: 760 });
  const permissions = page.getByRole("dialog");
  await permissions.getByRole("switch", { name: /config:read/ }).click();
  const choices = permissions.getByRole("radiogroup", { name: /config:apply/ });
  for (const name of ["Allow", "Deny", "Ask first"]) {
    const option = choices.getByRole("radio", { name, exact: true });
    await option.check();
    assert(await option.isChecked());
  }
  await btn("Apply").click();
  await page.waitForFunction(() =>
    window.fake.management.local?.review.includes("config:apply"),
  );
  await page.getByText("commit_transaction").waitFor();
  assert.equal(await page.locator('img[src="invalid"]').count(), 0);
  await btn("Approve once").click();
  await btn("Approve once").waitFor({ state: "detached" });
});

test("configuration shows the current directory and confirms a service restart", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    Object.assign(window.fake, {
      owner: "desktop",
      directory: "/private/alpha",
    });
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = (cmd, args) => {
      const a = args.action;
      if (a.type === "pickDirectory")
        return {
          token: "review",
          path: "/private/beta",
          running: true,
          new: false,
          device: "desktop-beta",
          counts: { egresses: 3, subscriptions: 2, nodes: 5, rules: 7 },
        };
      if (a.type === "switchDirectory") {
        if (!window.reviewedOnce) { window.reviewedOnce = true; throw "conflict"; }
        window.switched = a;
        window.fake.directory = "/private/beta";
        return;
      }
      return invoke(cmd, args);
    };
  });
  await btn("Configuration").click();
  await page.getByText("/private/alpha").waitFor();
  assert.equal(
    await page
      .locator(".resource-counts strong")
      .allTextContents()
      .then((a) => a.join(",")),
    "2,1,4,8,1,1",
  );
  await btn("Choose directory").click();
  await page.getByRole("dialog").getByText(/desktop-beta/).waitFor();
  await page.getByRole("dialog").getByText(/Egress 3 .*Subscriptions 2 .*Manual nodes 5 .*Routing rules 7/).waitFor();
  await btn("Cancel").click();
  assert.equal(await page.evaluate(() => window.switched), undefined);
  await btn("Choose directory").click();
  await btn("Switch and restart").click();
  await page.getByText(/Choose the directory again/).waitFor();
  await page.locator(".directory-path").getByText("/private/alpha").waitFor();
  await btn("Choose directory").click();
  await btn("Switch and restart").click();
  await page.locator(".directory-path").getByText("/private/beta").waitFor();
  assert.deepEqual(await page.evaluate(() => window.switched), {
    type: "switchDirectory",
    token: "review",
  });
});

test("stopped users can add a subscription directly and inspect resources", async (t) => {
  const { page, btn } = await desktop(t);
  await btn("Subscriptions").click();
  await btn("Add subscription").click();
  await page.getByLabel("Subscription URL", { exact: true }).waitFor();
  assert.equal(await page.getByLabel("Name", { exact: true }).inputValue(), "subscription");
  assert.equal(await page.getByText("1 · Resources").count(), 0);
  await page.getByLabel("Subscription URL", { exact: true }).fill("https://provider.example/sub");
  await btn("Save").click();
  await page.waitForFunction(() => window.calls.includes("checkProfile"));
  assert.equal(await page.evaluate(() => window.calls.includes("save")), false);
});

test("core navigation stays usable without overflow or placeholder text", async (t) => {
  const { page, btn } = await desktop(t);
  for (const name of ["Overview", "Egress", "Subscriptions", "Nodes", "Routes", "Traffic", "Settings", "Configuration"]) {
    await btn(name).click();
    assert.equal(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth), true, name);
    assert.equal(await page.evaluate(() => !/undefined|NaN/.test(document.body.innerText)), true, name);
  }
});

test("subscription details isolate namespaced nodes and preserve hidden URLs", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    window.fake.owner = "desktop";
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return {
          revision: "1",
          cacheFiles: { "one.snapshot": 1000000 },
          rows: [
            {
              kind: "Subscription",
              metadata: { name: "demo", namespace: "office" },
              spec: {
                source: { type: "auto", url: "<keep-private>" },
                cache: { path: "one.snapshot", maxAgeSeconds: 600 },
              },
            },
          ],
        };
      if (a.type === "inventory")
        return {
          items:
            a.kind === "nodes"
              ? [
                  { name: "other", "source.subscription": "demo" },
                  ...Array.from({ length: 12 }, (_, i) => ({
                    name: "server-" + i,
                    "source.subscription": "@6:office/demo",
                    protocol: "https",
                    "observed.state": "up",
                  })),
                ]
              : [],
          more: false,
        };
      if (a.type === "checkProfile") {
        window.checked = a.draft;
        throw "invalid";
      }
      return invoke(cmd, args);
    };
  });
  await btn("Subscriptions").click();
  await page.getByText("Provided nodes · 12").click();
  await page.getByText("server-11", { exact: true }).waitFor();
  assert.equal(await page.getByText("other", { exact: true }).count(), 0);
  await page.getByText("state/subscriptions/one.snapshot").waitFor();
  await btn("Edit").click();
  assert.equal(await page.getByLabel("Subscription URL",{exact:true}).inputValue(), "");
  await page.getByLabel("Maximum attempts").fill("5");
  await btn("Save and restart").click();
  const spec = await page.evaluate(() => window.checked[0].spec);
  assert.equal(spec.source.url, "<keep-private>");
  assert.equal(spec.refresh.maxAttempts, 5);
  assert.equal(spec.cache.maxAgeSeconds, 600);
});

test("audit records show an empty state, then structured events and a single close action", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    window.fake.management = { scopes: ["status:read"], reviews: [] };
    window.events = [];
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = (cmd, args) =>
      args.action.type === "mcpEvents"
        ? { events: window.events }
        : invoke(cmd, args);
  });
  await btn("Settings").click();
  await btn("Audit history").click();
  const dialog = page.getByRole("dialog");
  await dialog.getByText("No audit records yet").waitFor();
  assert.equal(await dialog.getByRole("button").count(), 1);
  assert.equal((await dialog.innerText()).includes("[]"), false);
  await btn("Close").click();
  await page.evaluate(() =>
    window.events.push({
      time: 1700000000,
      client: "demo",
      action: "get_status",
      outcome: "ok",
    }),
  );
  await btn("Audit history").click();
  await dialog.getByText("get_status").waitFor();
  await dialog.getByText("Succeeded").waitFor();
  await dialog.getByText(/Client · demo/).waitFor();
  await btn("Close").click();
  await btn("Enable MCP").click();
  await btn("Local permissions").click();
  await btn("Cancel").click();
});

test("visual routes separate traffic matching from proxy choice and serialize direct correctly", async (t) => {
  const { page, btn } = await desktop(t);
  await page.setViewportSize({ width: 831, height: 901 });
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return {
          revision: "r",
          rows: [
            {
              kind: "ProxyRule",
              metadata: { name: "office" },
              spec: { order: 30, catchAll: true, select: "any" },
            },
          ],
        };
      if (a.type === "parseProfile")
        return { rows: a.draft, yaml: JSON.stringify(a.draft) };
      return invoke(cmd, args);
    };
  });
  await btn("Routes").click();
  const target = page.getByLabel("Connection method");
  assert.equal(await target.inputValue(), "any");
  await target.selectOption("direct");
  await page.getByLabel("Match field").selectOption("targetPorts");
  await page.getByLabel("targetPorts", { exact: true }).fill("443, 8443");
  assert.equal(await target.inputValue(), "direct");
  await page
    .locator(".route-preview")
    .getByText("targetPorts 443, 8443 → Direct")
    .waitFor();
  await btn("Full settings YAML").click();
  const [rule] = JSON.parse(
    await page.getByLabel("Settings YAML").inputValue(),
  );
  assert.deepEqual(rule.spec, {
    order: 30,
    catchAll: false,
    proxy: "direct",
    match: { targetPorts: [443, 8443] },
  });
});

test("localized subscriptions use stable IDs, validate inputs and hide private addresses", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.savedRows = [];
    window.__TAURI__.core.invoke = (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return { revision: "r", rows: structuredClone(window.savedRows) };
      if (a.type === "checkProfile") return { yaml: JSON.stringify(a.draft) };
      if (a.type === "applyProfile") {
        window.savedRows = JSON.parse(a.yaml);
        for (const row of window.savedRows)
          row.spec.source.url = "<keep-private>";
        return;
      }
      return invoke(cmd, args);
    };
  });
  await btn("Subscriptions").click();
  await btn("Add subscription").click();
  const name = page.getByLabel("Name", { exact: true });
  const url = page.getByLabel("Subscription URL", { exact: true });
  await name.fill("测试机场");
  await url.fill("ftp://example.net/test");
  await btn("Save").click();
  assert(await url.evaluate((el) => el.validity.customError));
  await url.fill("https://example.net/fixture");
  assert.equal(await url.getAttribute("type"), "password");
  await page.getByLabel("Show subscription URL").check();
  assert.equal(await url.getAttribute("type"), "text");
  await btn("Save").click();
  await page.getByText("测试机场", { exact: true }).waitFor();
  const id = await page.evaluate(() => window.savedRows[0].metadata.name);
  assert.match(id, /^sub-[a-z0-9-]+$/);
  await btn("Edit").click();
  assert.equal(await name.inputValue(), "测试机场");
  assert.equal(await url.inputValue(), "");
  await name.fill("工作线路 A");
  await btn("Save").click();
  await page.getByText("工作线路 A", { exact: true }).waitFor();
  assert.equal(
    await page.evaluate(() => window.savedRows[0].metadata.name),
    id,
  );
  await btn("Add subscription").click();
  await name.fill("工作线路 A");
  await url.fill("https://example.net/other");
  await btn("Save").click();
  assert(await name.evaluate((el) => el.validity.customError));
  assert.equal(await page.evaluate(() => window.savedRows.length), 1);
});

test("manual Egress requires explicit fingerprint and restart confirmations", async (t) => {
  const { page, btn } = await desktop(t);
  page.setDefaultTimeout(6000);
  await page.evaluate(() => {
    window.fake.owner = "desktop";
    window.saved = 0;
    window.checks = 0;
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile") return { revision: "1", rows: [] };
      if (a.type === "checkProfile") {
        window.checks++;
        return { yaml: JSON.stringify(a.draft) };
      }
      if (a.type === "applyProfile") {
        window.saved++;
        return "2";
      }
      return invoke(cmd, args);
    };
  });
  await btn("Refresh").click();
  await btn("Egress").click();
  await btn("Enter manually").click();
  await page.getByLabel("Egress ID", { exact: true }).fill("east");
  await page.getByLabel("Server host", { exact: true }).fill("example.org");
  await page.getByLabel("Public key fingerprint", { exact: true }).fill(
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
  );
  const counts = () => page.evaluate(() => [window.checks, window.saved]);
  const prompts = [];
  const decisions = [false, true, false, true, true];
  page.on("dialog", async (dialog) => {
    prompts.push(dialog.message());
    if (decisions.shift()) await dialog.accept();
    else await dialog.dismiss();
  });
  await btn("Save and restart").click();
  assert.match(prompts[0], /independently verified/);
  assert.deepEqual(await counts(), [0, 0]);

  // A denied plugin command or a truthy Promise must never authorize a save.
  await page.evaluate(() => {
    window.nativeConfirm = window.confirm;
    window.confirm = () => Promise.resolve(true);
  });
  await btn("Save and restart").click();
  await page.evaluate(() => { window.confirm = () => Promise.reject("denied"); });
  await btn("Save and restart").click();
  await page.evaluate(() => { window.confirm = () => { throw new Error("denied"); }; });
  await btn("Save and restart").click();
  assert.deepEqual(await counts(), [0, 0]);
  await page.evaluate(() => { window.confirm = window.nativeConfirm; });

  await btn("Save and restart").click();
  assert.match(prompts[2], /Restart Ingress/);
  assert.deepEqual(await counts(), [1, 0]);
  await btn("Save and restart").click();
  await page.waitForFunction(() => window.saved === 1);
  assert.deepEqual(await counts(), [2, 1]);
  assert.equal(decisions.length, 0);
});

test("cancelling route changes keeps filters and the draft intact", async (t) => {
  const { page, btn } = await desktop(t);
  page.setDefaultTimeout(6000);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = (cmd, args) => {
      if (args.action.type === "openProfile")
        return {
          revision: "1",
          rows: [{
            kind: "ProxyRule",
            metadata: { name: "office" },
            spec: { order: 30, catchAll: true, select: "any", require: { udp: true } },
          }],
        };
      return invoke(cmd, args);
    };
  });
  await btn("Routes").click();
  const messages = [];
  page.on("dialog", async (dialog) => {
    messages.push(dialog.message());
    await dialog.dismiss();
  });
  const method = page.getByLabel("Connection method");
  await method.selectOption("direct");
  assert.equal(await method.inputValue(), "any");
  await btn("Remove rule").click();
  assert.equal(await method.inputValue(), "any");
  const name = page.getByLabel("name", { exact: true });
  await name.fill("work");
  await btn("Nodes").click();
  assert.equal(await name.inputValue(), "work");
  assert.deepEqual(messages, [
    "Switch to direct and remove the node filters?",
    "Remove from draft?",
    "Discard edits?",
  ]);
});

test("resource aliases stay distinct from authentication and routing IDs", async (t) => {
  const { page, btn } = await desktop(t);
  page.setDefaultTimeout(4000);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.rows = [];
    window.__TAURI__.core.invoke = (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return { revision: "1", rows: structuredClone(window.rows) };
      if (["parseProfile", "checkProfile"].includes(a.type))
        return { yaml: JSON.stringify(a.draft), rows: a.draft, peers: [] };
      if (a.type === "applyProfile") {
        window.rows = JSON.parse(a.yaml);
        return;
      }
      return invoke(cmd, args);
    };
  });
  const field = (name) => page.getByLabel(name, { exact: true });
  await btn("Nodes").click();
  await btn("Add node").click();
  await field("Name").fill("代理节点 · 香港");
  await field("Host").fill("proxy.example");
  await btn("Save").click();
  await page.getByText("代理节点 · 香港", { exact: true }).waitFor();
  const nodeId = await page.evaluate(() => window.rows[0].metadata.name);
  assert.match(nodeId, /^node-[a-z0-9-]+$/);
  await btn("Edit").click();
  await field("Name").fill("東京 2");
  await btn("Save").click();
  await page.getByText("東京 2", { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.rows[0].metadata.name), nodeId);
  await btn("Egress").click();
  await btn("Enter manually").click();
  await field("Egress ID").fill("不能当 ID");
  await field("Local alias (optional)").fill("东京出口");
  await field("Server host").fill("example.org");
  await field("Public key fingerprint").fill(
    "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
  );
  await btn("Save").click();
  assert(await field("Egress ID").evaluate((el) => el.validity.customError));
  await field("Egress ID").fill("east");
  page.once("dialog", (d) => d.accept());
  await btn("Save").click();
  await page.getByText("东京出口", { exact: true }).waitFor();
  await btn("Edit").click();
  assert(await field("Egress ID").evaluate((el) => el.readOnly));
  await btn("Cancel").click();
  await btn("Routes").click();
  await field("Rule type").selectOption("EgressRule");
  await field("name").fill("办公网络");
  assert.equal(await field("egressRef").inputValue(), "east");
  assert.equal(
    await field("egressRef").locator("option:checked").innerText(),
    "东京出口",
  );
  await page
    .locator(".route-preview")
    .getByText(/东京出口/)
    .waitFor();
  await btn("Full settings YAML").click();
  const rule = JSON.parse(await field("Settings YAML").inputValue()).at(-1);
  assert.equal(rule.metadata.name, "egressrule");
  assert.equal(rule.desktopDisplayName, "办公网络");
  assert.equal(rule.spec.egressRef, "east");
});

test("listener and policy aliases resolve within their namespace and keep stored references", async (t) => {
  const { page, btn } = await desktop(t);
  page.setDefaultTimeout(4000);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return {
          revision: "v",
          rows: [
            {
              kind: "Listener",
              metadata: { name: "local" },
              spec: { type: "mixed" },
            },
            {
              kind: "Listener",
              metadata: { name: "local", namespace: "team" },
              desktopDisplayName: "其他入口",
              spec: { type: "mixed" },
            },
            {
              kind: "TrafficPolicy",
              metadata: { name: "default" },
              desktopDisplayName: "均衡策略",
              spec: { scheduler: "effectiveCapacityWeighted" },
            },
            {
              kind: "Egress",
              metadata: { name: "east" },
              desktopDisplayName: "办公出口",
              spec: { trafficPolicyRef: "default" },
            },
            {
              kind: "EgressRule",
              metadata: { name: "office", annotations: "<keep-private>" },
              desktopDisplayName: "办公流量",
              spec: { egressRef: "east", order: 10, catchAll: true },
            },
          ],
        };
      if (a.type === "parseProfile")
        return { rows: a.draft, yaml: JSON.stringify(a.draft) };
      return invoke(cmd, args);
    };
  });
  await btn("Configuration").click();
  await btn("Advanced settings").click();
  await page.getByLabel("name", { exact: true }).fill("本地入口");
  await page
    .locator(".edit-list button")
    .filter({ hasText: "办公出口" })
    .click();
  const policy = page.getByLabel("trafficPolicyRef");
  assert.equal(await policy.inputValue(), "default");
  assert.equal(await policy.locator("option:checked").innerText(), "均衡策略");
  await btn("Next · Routing rules").click();
  await page.getByLabel("Match field").selectOption("listenerRefs");
  await page.getByLabel("本地入口").check();
  assert.equal(await page.getByLabel("其他入口").count(), 0);
  await page
    .locator(".route-preview")
    .getByText(/本地入口.*办公出口/)
    .waitFor();
  await btn("Duplicate").click();
  await btn("Advanced YAML").click();
  const rows = JSON.parse(await page.getByLabel("Settings YAML").inputValue());
  assert.equal(rows[0].metadata.name, "local");
  assert.deepEqual(rows.at(-1).spec.match.listenerRefs, ["local"]);
  assert.equal(rows.at(-1).desktopDisplayName, undefined);
  assert.equal(rows.at(-1).metadata.annotations, undefined);
  assert.equal(rows.at(-2).metadata.annotations, "<keep-private>");
});

test("enrollment guide copies only the active device and distinguishes connection evidence", async (t) => {
  const { btn, page } = await desktop(t);
  page.setDefaultTimeout(4000);
  await page.evaluate(() => {
    navigator.clipboard.writeText = async (text) => (window.copied = text);
    window.fake.owner = "desktop";
    window.sessions = [
      {
        session_id: "a",
        egress_id: "east",
        state: "active",
        freshness: "fresh",
        ready_paths: 1,
      },
      {
        session_id: "b",
        egress_id: "west",
        state: "active",
        freshness: "stale",
        ready_paths: 2,
      },
      {
        session_id: "c",
        egress_id: "south",
        state: "connecting",
        freshness: "fresh",
        ready_paths: 0,
        connect_timeout: true,
      },
    ];
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile")
        return {
          rows: ["east", "west", "south", "north"].map((name) => ({
            kind: "Egress",
            metadata: { name },
            desktopDisplayName: "alias " + name,
            spec: { publicKey: "server" },
          })),
        };
      if (a.type === "inventory")
        return {
          items:
            a.kind === "sessions"
              ? window.sessions
              : [
                  {
                    session_id: "a",
                    egress_id: "east",
                    freshness: "fresh",
                    state: "active",
                    path_id: "p1",
                    rtt_ms: 42,
                  },
                  {
                    session_id: "b",
                    egress_id: "west",
                    freshness: "fresh",
                    state: "active",
                    path_id: "p2",
                    rtt_ms: 2,
                  },
                ],
        };
      return invoke(cmd, args);
    };
  });
  await btn("Egress").click();
  await btn("Copy ID").click();
  assert.equal(await page.evaluate(() => window.copied), "desktop-demo");
  await btn("Copy fingerprint").click();
  const pin = await page.evaluate(() => window.copied);
  assert.equal(pin.length, 43);
  await btn("Copy authorization command").click();
  assert.equal(
    await page.evaluate(() => window.copied),
    "pathchordctl enroll add --ingress-id desktop-demo --public-key " + pin,
  );
  const card = (id) =>
    page.locator(".enrolled-server").filter({ hasText: "alias " + id });
  await card("east")
    .getByText(/Connected.*42 ms/)
    .waitFor();
  await card("east").getByText("Authorization guide").click();
  const guide = card("east").locator(".enroll-guide");
  assert.equal(await guide.locator(":scope > h3").innerText(), "Command line");
  assert(await guide.locator("code").first().isVisible());
  assert(await guide.locator("details ol").isHidden());
  await guide.getByText("Web console (optional)").click();
  assert(await guide.locator("details ol").isVisible());
  await card("east")
    .getByRole("button", { name: "Copy authorization command" })
    .click();
  assert.equal(
    await page.evaluate(() => window.copied),
    "pathchordctl enroll add --egress-id east --ingress-id desktop-demo --public-key " +
      pin,
  );
  await card("west")
    .getByText(/status unavailable/)
    .waitFor();
  await card("south").getByText("Connection diagnostics").click();
  await card("south")
    .getByText(/timed out/)
    .waitFor();
  await card("north")
    .getByText(/authorization unknown/)
    .waitFor();
  assert.equal(
    await page.evaluate(() => window.calls.includes("submitInvitation")),
    false,
  );
  await page.evaluate(() => {
    window.sessions[2].connect_timeout=false;
    window.sessions[2].admission_rejected=true;
  });
  await btn("Refresh").click();
  await card("south").getByText("Connection diagnostics").click();
  await card("south").getByText(/Path admission rejected/).waitFor();
  await page.evaluate(() => (window.fake.preferences.device = "changed"));
  await btn("Refresh").click();
  await page.getByText(/Cannot verify the local identity/).waitFor();
  assert.equal(await btn("Copy authorization command").count(), 0);
});

test("local settings isolate forms and validate the complete profile", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => {
    window.fake.platform = "linux";
    const invoke = window.__TAURI__.core.invoke;
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile") return {
        revision: "r",
        rows: [
          { kind: "Listener", metadata: { name: "loop" }, spec: { type: "mixed", bind: "127.0.0.1:7890" } },
          { kind: "DNSPolicy", metadata: { name: "dns" }, spec: { defaultRoute: "local" } },
          { kind: "TrafficPolicy", metadata: { name: "default" }, spec: { scheduler: "effectiveCapacityWeighted" } },
        ],
      };
      if (a.type === "checkProfile") {
        window.checkedDraft = a.draft;
        return { rows: a.draft, yaml: "", peers: [] };
      }
      return invoke(cmd, args);
    };
  });
  await btn("Configuration").click();
  await btn("Listeners").click();
  await btn("Listeners · loop").waitFor();
  assert.equal(await btn("Advanced YAML").count(), 0);
  assert.equal(await btn("+ Add Egress").count(), 0);
  await btn("Exit editor").click();
  await btn("DNS settings").click();
  await page.getByLabel("defaultRoute", { exact: true }).waitFor();
  assert.equal(await btn("Listeners · loop").count(), 0);
  await btn("Exit editor").click();
  await btn("TUN adapter").click();
  await btn("+ Add TUN adapter").click();
  assert.equal(await page.getByLabel("interface", { exact: true }).inputValue(), "PathChord");
  page.once("dialog", dialog => dialog.accept());
  await btn("Exit editor").click();
  await btn("Path scheduling").click();
  await page.getByLabel("sessionReplicationBudgetBps").fill("8000");
  await btn("Validate").click();
  await page.waitForFunction(() => window.checkedDraft);
  const rows = await page.evaluate(() => window.checkedDraft);
  assert.equal(rows.length, 3);
  assert.equal(rows[0].spec.bind, "127.0.0.1:7890");
  assert.equal(rows[2].spec.sessionReplicationBudgetBps, 8000);
});

test("advanced settings keep resource identity across YAML changes and review", async (t) => {
  const { btn, page } = await desktop(t);
  await page.evaluate(() => {
    const original = window.__TAURI__.core.invoke;
    const rows = [
      { kind: "Listener", metadata: { name: "loop" }, spec: { bind: "127.0.0.1:7890" } },
      { kind: "DNSPolicy", metadata: { name: "dns" }, spec: { defaultRoute: "local" } },
      { kind: "NodeProbePolicy", metadata: { name: "probe" }, spec: { timeoutSeconds: 5 } },
      { kind: "Listener", metadata: { namespace: "office", name: "loop" }, spec: { bind: "127.0.0.1:7891" } },
    ];
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile") return { revision: "r", rows };
      if (["parseProfile", "checkProfile"].includes(a.type)) {
        const next = typeof a.draft === "string" ? JSON.parse(a.draft) : a.draft;
        return { rows: next, yaml: JSON.stringify(next), peers: [] };
      }
      return original(cmd, args);
    };
  });
  await btn("Configuration").click();
  await btn("Advanced settings").click();
  const types = page.getByLabel("Resource type");
  await types.waitFor();
  for (const kind of ["DNSPolicy", "NodeProbePolicy"])
    assert.equal(await types.locator('option[value="' + kind + '"]').count(), 0);
  await btn("Node probes · probe").click();
  await btn("Advanced YAML").click();
  const yaml = page.getByLabel("Settings YAML");
  const next = JSON.parse(await yaml.inputValue()).slice(1);
  next[2].spec.bind = "127.0.0.1:7892";
  await yaml.fill(JSON.stringify(next));
  await btn("Visual editor").click();
  await page.getByLabel("timeoutSeconds").waitFor();
  await btn("Review changes").click();
  const summary = await page.getByRole("dialog").innerText();
  assert.match(summary, /− Listener\/loop/);
  assert.match(summary, /Listener\/office\/loop\.spec\.bind/);
  assert.doesNotMatch(summary, /DNSPolicy|NodeProbePolicy|Resource order changed/);
});

test("stopped subscriptions fetch on add, retain nodes after failure and isolate namespaces", async (t) => {
  const { page, btn } = await desktop(t);
  await page.evaluate(() => {
    const invoke = window.__TAURI__.core.invoke;
    window.downloads = [];
    let rows = [{
      kind: "Subscription", metadata: { namespace: "office", name: "demo" },
      spec: { source: { type: "auto" }, cache: { path: "office.snapshot" } },
    }];
    window.__TAURI__.core.invoke = async (cmd, args) => {
      const a = args.action;
      if (a.type === "openProfile") return { revision: "current", rows };
      if (a.type === "checkProfile") return { yaml: JSON.stringify(a.draft) };
      if (a.type === "applyProfile") {
        rows = JSON.parse(a.yaml);
        rows[1].spec.cache = { path: "demo.snapshot" };
        rows[1].spec.source.url = "<keep-private>";
        return "current";
      }
      if (a.type === "subscriptionCache") {
        if (a.refresh) {
          window.downloads.push(a);
          if (window.downloads.length > 1) throw "subscriptionCache";
          return {};
        }
        return {
          statuses: { "@6:office/demo": "expired", demo: "loaded" },
          items: [{ id: "node-1", name: "Tokyo", protocol: "socks5",
            "observed.state": "unknown", "source.subscription": "demo" }],
          more: false,
        };
      }
      return invoke(cmd, args);
    };
  });
  await btn("Subscriptions").click();
  await page.getByText("Cache expired. Refresh to view nodes.").waitFor();
  await btn("Add subscription").click();
  await page.getByLabel("Name", { exact: true }).fill("demo");
  await page.getByLabel("Subscription URL", { exact: true }).fill("https://example.org/private");
  await btn("Save").click();
  await page.getByText("Subscription refreshed.").waitFor();
  assert.equal(await page.getByText("Cached nodes · 1").count(), 1);
  await page.getByText("socks5 · Unknown").waitFor();
  await btn("Refresh provider").last().click();
  await page.getByText(/Refresh failed/).waitFor();
  await page.getByText("Cached nodes · 1").waitFor();
  await btn("Nodes").click();
  await page.getByText("Tokyo", { exact: true }).waitFor();
  assert.equal(await btn("Prefer").count(), 0);
  assert.equal(await btn("Probe nodes").count(), 0);
  assert.deepEqual(await page.evaluate(() => window.downloads),
    Array(2).fill({ type: "subscriptionCache", revision: "current", refresh: "demo" }));
  assert.equal(await page.evaluate(() => window.calls.includes("start")), false);
});

test("sync reviews the whole group before restoring, and attached services stay read-only", async t => {
  const {page,btn}=await desktop(t);
  await page.evaluate(()=>{
    window.fake.owner="desktop";
    const original=window.__TAURI__.core.invoke;
    window.syncWrites=[];
    window.__TAURI__.core.invoke=async (cmd,args)=>{
      if(args.action.type!=="sync")return original(cmd,args);
      const q=args.action.command;
      const change={group_id:"g",kind:"DNSPolicy",name:"dns",namespace:"default",digest:"digest",operation:"update"};
      let result;
      if(q.operation==="sync.status")result={sources:[{source:"source-id",origin:"https://sync.invalid",direction:"manual",mode:"unsigned",head:3,staged:1,deliveries:[]}]};
      else if(q.operation==="sync.history")result={items:[{change,revision:3,applied:3,commit_id:"commit"}]};
      else if(q.operation==="sync.recover"&&q.preview)result={source:"source-id",preview_id:"recovery",decision:"review_epoch",previous:{epoch:"old",revision:1},proposed:{epoch:"new",revision:101},held:2,unresolved_mappings:0};
      else if(q.preview)result={source:"source-id",preview_id:"approved",changes:[change,{...change,name:"second"}],discarded_edits:[{resource:change}]};
      else {window.syncWrites.push(q); result={activation:"pending_reload"};}
      return {generation:9,result};
    };
  });
  await btn("Settings").click();
  await btn("Manage sync").click();
  await btn("Review recovery").click();
  await page.getByText(/Proposed Epoch.*101/).waitFor();
  await btn("Accept recovery").click();
  await btn("Cancel").click();
  assert.deepEqual(await page.evaluate(()=>window.syncWrites),[]);
  await page.getByText("Sensitive data sharing").click();
  await btn("Change sharing").first().click();
  await page.getByText(/Signatures do not encrypt/).waitFor();
  await btn("Cancel").click();
  assert.deepEqual(await page.evaluate(()=>window.syncWrites),[]);
  await btn("History").click();
  await btn("Restore locally").click();
  await page.getByText("default/DNSPolicy/second",{exact:false}).waitFor();
  await btn("Cancel").click();
  assert.deepEqual(await page.evaluate(()=>window.syncWrites),[]);
  await btn("Restore locally").click();
  await btn("Confirm").click();
  await page.getByText("Saved. Reload to activate.").waitFor();
  assert.deepEqual(await page.evaluate(()=>window.syncWrites),[{operation:"sync.restore",preview:false,generation:9,body:{source:"source-id",commit_id:"commit",group_id:"g",preview_id:"approved"}}]);
  await page.evaluate(()=>window.fake.owner="external");
  await btn("Refresh").click();
  await btn("Manage sync").click();
  await btn("History").click();
  await page.getByText("default/DNSPolicy/dns",{exact:true}).waitFor();
  for(const name of ["Restore locally","Invite reader","Detach source","Add source","Review recovery"])assert.equal(await btn(name).count(),0);
});
