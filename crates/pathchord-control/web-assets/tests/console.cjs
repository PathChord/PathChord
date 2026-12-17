// Run with Node, playwright and CHROMIUM_PATH set to a local Chromium executable.
// The HTTP fixture serves the same ordered scripts as the gateway.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const { chromium } = require("playwright");
const read = name => fs.readFileSync(__dirname + "/../" + name,"utf8");
const script = ["locale","observations","devices","app"].map(name => read(name+".js")).join("\n");
let denial = false, role = "ingress", failure = 503, delayed, eof, sessions = 3;
const requests = [];
const server = http.createServer((req,res) => {
  const path = req.url.split("?")[0];
  if (path === "/") return res.end(read("index.html"));
  if (path === "/assets/app.css") return res.writeHead(200,{"Content-Type":"text/css"}).end(read("app.css"));
  if (path === "/assets/app.js") return res.writeHead(200,{"Content-Type":"text/javascript"}).end(script);
  requests.push(path);
  const ok = result => res.end(JSON.stringify({ok:true,result,observed_generation:{value:4}}));
  const fail = status => res.writeHead(status).end(JSON.stringify({ok:false,error:{message:"fixture error"}}));
  if (path === "/api/v1/capabilities") {
    if (denial) return fail(401);
    if (role === "old") return fail(404);
    const common = ["status","sessions","metrics","events","paths"];
    return ok({role,context:"1",reads:common.concat(role === "egress" ? ["devices"] : ["nodes","subscriptions","proxy","listeners","rules"]),writes:[]});
  }
  if (path === "/api/v1/status") {
    if (role === "egress") return ok({egress_id:"exit",authorization_generation:4,runtime:{running:true,active_paths:1,active_sessions:1,freshness:"fresh"}});
    return ok({sessions,configuration_generation:7,ready_paths:2,control_plane:{state:"running"},runtime_snapshot:{state:"fresh",data_plane:"fresh",listeners_ready:true}});
  }
  if (path === "/api/v1/metrics/snapshot") {
    if (failure) return fail(failure);
    return ok({captured_at_ms:Date.now(),freshness:"fresh",egress:{effective_capacity_bps:12000000,current_wire_rate_bps:5000000,admission_allowed:true}});
  }
  if (path === "/api/v1/events") {
    res.writeHead(200,{"Content-Type":"text/event-stream"});
    res.write(": connected\n\n");
    eof = () => res.end();
    return;
  }
  if (path === "/api/v1/nodes") {
    delayed = () => ok({items:[{id:"secret-old-node"}]});
    return;
  }
  if (path === "/api/v1/subscriptions") return ok({items:[{id:"secret-old-subscription"}]});
  if (path === "/api/v1/rules") return ok({editable:true,revision:"v1",rules:[],yaml:"# draft",egresses:[]});
  if (path === "/api/v1/system-proxy") return ok({enabled:false,platform_effect:"unsupported",owner_scope:"unsupported"});
  if (path === "/api/v1/sessions") return ok({items:[{session_id:"s".repeat(120),state:"active",ingress_id:"phone",ready_path_count:1}]});
  return ok({items:[]});
});

(async () => {
  await new Promise(done => server.listen(0,"127.0.0.1",done));
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    const page = await browser.newPage({viewport:{width:1280,height:800},locale:"en-US"});
    const errors = [];
    page.on("pageerror", err => { errors.push(err.message); console.error(err.message); });
    page.setDefaultTimeout(6000);
    const wait = (selector,expected) => page.waitForFunction(([sel,needle]) => document.querySelector(sel)?.textContent.includes(needle), [selector,expected]);
    const click = id => page.locator("#"+id).click();
    const view = name => page.locator('[data-view="'+name+'"]').click();
    const fits = async () => assert(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    const contrast = async () => {
      const ratios = await page.evaluate(() => {
        function luminance(color) {
          const rgb = color.match(/[0-9.]+/g).slice(0,3).map(v => v/255)
            .map(v => v <= 0.04045 ? v/12.92 : ((v+0.055)/1.055)**2.4);
          return 0.2126*rgb[0] + 0.7152*rgb[1] + 0.0722*rgb[2];
        }
        return [".topbar", ".metric strong", "#readiness", ".tab.active", "#refresh"].map(query => {
          const el = document.querySelector(query);
          let bg = el;
          while (getComputedStyle(bg).backgroundColor === "rgba(0, 0, 0, 0)") bg = bg.parentElement;
          const a = luminance(getComputedStyle(el).color);
          const b = luminance(getComputedStyle(bg).backgroundColor);
          return (Math.max(a,b)+0.05)/(Math.min(a,b)+0.05);
        });
      });
      assert(ratios.every(ratio => ratio >= 4.5),JSON.stringify(ratios));
    };
    await page.goto("http://127.0.0.1:"+server.address().port);
    await wait("#metrics-health","Unknown");
    await wait("#metric-sessions","3");
    await fits();
    await contrast();
    await page.locator("#authenticate").focus();
    await page.keyboard.press("Enter");
    assert(await page.locator("#token").isVisible());
    await page.keyboard.press("Escape");
    assert(await page.locator("#authenticate").evaluate(el => el === document.activeElement));
    failure = 0;
    await click("refresh");
    await wait("#capacity","12");
    failure = 503; sessions++;
    await click("refresh");
    await wait("#metrics-health","Stale");
    await wait("#metric-sessions","4");
    await wait("#capacity","12");
    failure = 403;
    await click("refresh");
    await wait("#capacity","—");
    await wait("#metric-sessions","4");
    failure = 0;
    eof();
    await wait("#stream-health","interrupted");
    await wait("#stream-health","Live events");
    await wait("#capacity","12");
    await view("rules");
    await wait("#rules-state","Saved");
    await click("rules-yaml");
    await page.locator("#rules-source").fill("# do not overwrite");
    sessions++;
    await click("refresh");
    await wait("#metric-sessions","5");
    assert.equal(await page.locator("#rules-source").inputValue(),"# do not overwrite");
    await view("proxy");
    await wait("#proxy-enabled","Manual");
    assert(await page.locator("#proxy-form").isHidden());
    await view("subscriptions");
    await wait("#subscriptions-body","secret-old-subscription");
    assert(await page.locator("#new-subscription").isHidden());
    await view("nodes");
    for (let i=0; i<100 && !delayed; i++) await page.waitForTimeout(20);
    assert(delayed);
    role = "egress";
    requests.length = 0;
    await click("authenticate");
    await page.fill("#token","next");
    page.once("dialog",dialog => dialog.accept());
    await page.locator("#auth-form button[type=submit]").click();
    await wait("#role","Egress");
    delayed();
    await view("devices");
    await wait("#device-summary","exit");
    assert(!requests.some(path => /subscriptions|nodes|listeners|system-proxy|connections/.test(path)));
    assert(!(await page.locator("body").textContent()).includes("secret-old"));
    await page.setViewportSize({width:390,height:844});
    await click("menu");
    await view("sessions");
    await wait("#sessions-body","phone");
    await fits();
    await click("theme");
    await page.waitForFunction(() => document.documentElement.dataset.theme === "dark");
    await contrast();
    await click("language");
    await wait("#role","Egress");
    await wait("#overview-title","概览");
    await fits();
    denial = true;
    await click("refresh");
    await wait("#discovery","拒绝");
    assert.equal(await page.locator("#metric-sessions").innerText(),"—");
    denial = false; role = "ingress";
    await click("refresh");
    await wait("#role","Ingress");
    await click("menu");
    await view("rules");
    await wait("#rules-state","已保存");
    await click("add-egress-rule");
    assert(await page.locator("#rule-dialog").isVisible());
    await page.keyboard.press("Escape");
    role = "old";
    await click("refresh");
    await wait("#discovery","旧版");
    assert.equal(await page.locator(".tab:not([hidden])").count(),1);
    assert.deepEqual(errors,[]);
    console.log("Console fixture checks passed");
  } finally {
    await browser.close();
  }
})().catch(error => {console.error(error); process.exitCode = 1;}).finally(() => server.close());
