// Run with Node, playwright and CHROMIUM_PATH set to a local Chromium executable.
// The HTTP fixture serves the same ordered scripts as the gateway.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const { chromium } = require("playwright");
const read = name => fs.readFileSync(__dirname + "/../" + name,"utf8");
const script = ["locale","observations","devices","sync","app"].map(name => read(name+".js")).join("\n");
let suggest = true, denial = false, role = "ingress", failure = 503, delayed, eof, sessions = 3;
const requests = [];
let savedCard, syncMutation;
const syncSource = "00000000-0000-4000-8000-000000000001";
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
    return ok({role,context:"1",sync_peer_review:true,sync_operations:["sync.status","sync.diff","sync.history","sync.preview","sync.review","sync.fetch"],reads:common.concat("sync",role === "egress" ? ["devices"] : ["nodes","subscriptions","proxy","listeners","rules","egresses"]),writes:role === "ingress" ? ["egresses"] : []});
  }
  if (path.startsWith("/api/v1/sync/")) {
    let data = "";
    req.on("data", part => data += part);
    return req.on("end", () => {
      const body = JSON.parse(data);
      const send = result => res.end(JSON.stringify({ok:true,result,observed_generation:{scope:"sync",value:18}}));
      if(path.endsWith("/status")) return send({sources:[{source:syncSource,origin:"https://sync.invalid",head:2,epoch:"epoch-1",staged:1,deliveries:[],mode:"unsigned",direction:"pull"}]});
      if(path.endsWith("/diff")) return send({items:[{commit_id:"first",revision:2,group_id:"unit",applied:0,change:{name:"<img onerror=alert()>",kind:"Rule",namespace:"default",operation:"create",digest:"digest"}}]});
      if(path.endsWith("/history")) return send({items:[{commit_id:"second",revision:3,group_id:"peer",applied:0,
        change:{name:"mobile",kind:"DeviceGrant",namespace:"default",operation:"create",digest:"digest"}}]});
      if(path.endsWith("/preview")) {
        if(body.body.identity) {
          assert.equal(body.body.group_id,"peer");
          return send({source:syncSource,preview_id:"peer-preview",identity:{role:"egress",peer:"exit",target:"mobile",fingerprint:"independent-pin"}});
        }
        assert.equal(body.operation,"sync.review");
        assert.equal(body.body.group_id,"unit");
        return send({source:syncSource,preview_id:"preview",group_digest:"group-digest",
          changes:[{namespace:"default",kind:"Rule",name:"other-member",operation:"update",digest:"second-digest",content:"hidden-content"}]});
      }
      assert.equal(path,"/api/v1/sync/review");
      assert.equal(req.headers["x-pathchord-generation"],"18");
      syncMutation = body;
      send({affected:1,activation:"pending_reload"});
    });
  }
  if (path === "/api/v1/status") {
    if (role === "egress") return ok({egress_id:"exit",egress_public_key:"server-key",device_permissions:{write:true},authorization_generation:4,runtime:{running:true,active_paths:1,active_sessions:1,freshness:"fresh"}});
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
  if (path === "/api/v1/enrollment/connection-card") return ok({document:JSON.stringify({kind:"connection",egressId:"exit",publicKey:"server-key",endpoints:[{host:"exit.example",port:443}]})});
  if (path === "/api/v1/authorizations") return ok(req.method==="POST" ? {} : {items:[]});
  if (path === "/api/v1/nodes") {
    if (suggest) return ok({items:[{id:"Tokyo",admin:{tags:["jp"]}}]});
    delayed = () => ok({items:[{id:"secret-old-node"}]});
    return;
  }
  if (path === "/api/v1/listeners") return ok({items:[{id:"office",kind:"mixed",bind:"127.0.0.1:7890"}]});
  if (path === "/api/v1/subscriptions") return ok({items:[{id:"secret-old-subscription"}]});
  if (path === "/api/v1/egresses") {
    const respond = () => ok({revision:"v1",request:{kind:"request",v:1,ingressId:"device",publicKey:"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"},editable:true,items:savedCard ? [{name:"test-exit",publicKey:"server-key",endpoints:[]}] : []});
    if (req.method === "GET") return respond();
    let body = "";
    req.on("data", chunk => body += chunk);
    return req.on("end", () => {savedCard = JSON.parse(body); respond();});
  }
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
    await view("sync");
    await wait("#sync-sources","https://sync.invalid");
    assert.equal(await page.locator("#sync-sources button").count(),3);
    await page.getByRole("button",{name:"Pending changes"}).click();
    await wait("#sync-changes","<img onerror=alert()>");
    assert.equal(await page.locator("#sync-changes img").count(),0);
    await page.getByRole("button",{name:"Review group"}).click();
    await wait("#sync-detail","group-digest");
    await wait("#sync-detail","default/Rule/other-member");
    await wait("#sync-detail","second-digest");
    assert(!(await page.textContent("#sync-detail")).includes("hidden-content"));
    await click("sync-back");
    assert.equal(syncMutation,undefined);
    await page.getByRole("button",{name:"Review group"}).click();
    await click("sync-confirm");
    await page.waitForFunction(()=>!document.getElementById("sync-review").open);
    await wait("#sync-health","Last refresh");
    await page.waitForFunction(()=>!document.getElementById("sync-sources").inert);
    assert.equal(syncMutation.preview_id,"preview");
    assert.equal(syncMutation.source,syncSource);
    await page.getByRole("button",{name:"History",exact:true}).click();
    await wait("#sync-changes","DeviceGrant");
    await page.getByRole("button",{name:"Review group"}).click();
    await wait("#sync-detail","independent-pin");
    await click("sync-back");
    assert.equal(syncMutation.preview_id,"preview");
    await view("listeners");
    await page.selectOption("#listener-source", "office");
    await page.fill("#listener-port", "9090");
    assert.equal(await page.textContent("#listener-yaml"), 'bind: "127.0.0.1:9090"\n');
    await click("refresh");
    await wait("#listener-yaml", "9090");
    await page.selectOption("#listener-source", "");
    await page.fill("#listener-name", "office");
    assert.equal(await page.textContent("#listener-yaml"), "");
    await page.fill("#listener-name", "new-http");
    await page.selectOption("#listener-kind", "http");
    await wait("#listener-yaml", "protocols: [tcp]");
    const downloaded = page.waitForEvent("download");
    await page.click("#listener-draft button");
    const file = await downloaded;
    assert.equal(fs.readFileSync(await file.path(), "utf8"), await page.textContent("#listener-yaml"));
    await view("egresses");
    await page.waitForFunction(() => document.querySelector("#public-request").value.includes("device"));
    const requestDownload = page.waitForEvent("download");
    await click("save-request");
    const requestFile = await requestDownload;
    assert.equal(requestFile.suggestedFilename(), "request.json");
    assert.equal(JSON.parse(fs.readFileSync(await requestFile.path(),"utf8")).ingressId,"device");
    async function checkGuide(selector) {
      const guide = page.locator(selector);
      assert(await guide.locator("code").first().isVisible());
      assert(await guide.locator("details > :nth-child(2)").isHidden());
      await guide.locator("details > summary").click();
      assert(await guide.locator("details > :nth-child(2)").isVisible());
    }
    await page.click("#authorization-help > summary");
    await checkGuide("#authorization-help");
    await wait("#enroll-cli","pathchordctl enroll add --ingress-id device --public-key AQEB");
    await page.click("#authorization-help > summary");
    const card = JSON.stringify({kind:"connection",egressId:"test-exit",publicKey:"server-key",endpoints:[{host:"server.example",port:443}]});
    await page.fill("#connection-json",card);
    page.once("dialog",dialog => dialog.dismiss());
    await page.click("#add-server button");
    assert(!savedCard);
    page.once("dialog",dialog => dialog.accept());
    await page.click("#add-server button");
    await wait("#saved-egresses","test-exit");
    assert.deepEqual(savedCard,{revision:"v1",card,verified:true});
    await view("rules");
    await wait("#rules-state","Saved");
    await click("add-proxy-rule");
    const panel = await page.locator("#rule-dialog").boundingBox();
    const browserPane = await page.locator("#rule-browser").boundingBox();
    assert(panel.x >= browserPane.x + browserPane.width);
    await fits();
    await page.selectOption("#condition-options","targetHosts");
    const hosts = page.locator("#rule-common .tokens input:visible");
    await hosts.evaluate(input => {
      const data = new DataTransfer();
      data.setData("text/plain","example.org\nexample.net");
      input.dispatchEvent(new ClipboardEvent("paste",{clipboardData:data,cancelable:true}));
    });
    assert.equal(await page.locator("#rule-common .token").count(),2);
    await page.click('#rule-common [aria-label="Remove example.net"]');
    page.once("dialog",dialog => dialog.dismiss());
    await click("add-egress-rule");
    assert.equal(await page.inputValue("#rule-name"),"proxy-1");
    assert(await page.isDisabled("#rules-yaml"));
    await page.selectOption("#rule-action","select");
    await wait("#proxy-tags","Tokyo");
    await page.fill("#rule-selector .tokens input","jp");
    await wait("#rule-summary","example.org → Proxy selector · Tags · jp");
    const apply = await page.locator("#rule-form [type=submit]").boundingBox();
    assert(apply.y + apply.height <= page.viewportSize().height);
    await page.click("#rule-form [type=submit]");
    await click("add-proxy-rule");
    await click("rule-all");
    await page.click("#rule-form [type=submit]");
    await page.dragAndDrop("#proxy-rules .rule-row:first-child .drag-handle","#proxy-rules .rule-row:last-child");
    await wait("#proxy-rules .rule-row:first-child","proxy-2");
    await page.fill("#rule-search","example.org");
    assert.equal(await page.locator("#proxy-rules .rule-row:visible").count(),1);
    await page.fill("#rule-search","");
    page.once("dialog",dialog => dialog.accept());
    await click("rules-reload");
    await wait("#rules-state","Saved");
    suggest = false;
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
    await page.click("#view-devices .enrollment-help > summary");
    await checkGuide("#view-devices details.enrollment-help");
    assert.equal(await page.textContent("#enroll-cli"),"");
    await click("device-add");
    await page.fill("#device-id","phone");
    await page.fill("#device-key","AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE");
    await page.check("#device-verify input");
    await page.click("#device-actions button[type=submit]");
    await click("enrollment-card");
    assert(await page.isVisible("#card-dialog"));
    await page.fill("#card-addresses","exit.example:443");
    await page.click("#card-form button[type=submit]");
    await wait("#card-identity","server-key");
    await page.evaluate(()=>navigator.clipboard.writeText=async value=>{window.copiedCard=value;});
    await click("card-copy");
    assert.equal(await page.evaluate(()=>JSON.parse(window.copiedCard).egressId),"exit");
    await page.keyboard.press("Escape");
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
    await click("add-proxy-rule");
    await page.click("#rule-advanced summary");
    await page.fill("#rule-name","工作线路 A");
    await page.selectOption("#condition-options","targetPorts");
    await page.fill("#rule-common .tokens input:visible","65536");
    await page.click("#rule-form [type=submit]");
    await wait("#rule-error","65535");
    await page.click("#rule-common .token");
    await page.fill("#rule-common .tokens input:visible","443,8443");
    await click("rule-all");
    assert(await page.isHidden("#rule-match"));
    await click("rule-all");
    assert.equal(await page.inputValue("#rule-match-targetPorts"),"443\n8443");
    await page.selectOption("#condition-options","protocols");
    await page.check('#rule-common input[value="tcp"]');
    await page.click("#rule-form [type=submit]");
    await wait("#proxy-rules","工作线路 A");
    await wait("#proxy-rules","目标端口 · 443, 8443");
    await wait("#proxy-rules","协议 · tcp");
    await page.click('#proxy-rules button[aria-label^="编辑"]');
    assert.equal(await page.inputValue("#rule-name"),"工作线路 A");
    assert.equal(await page.textContent("#rule-id"),"proxy-1");
    await page.fill("#rule-name","工作线路 B");
    assert(await page.isChecked('#rule-common input[value="tcp"]'));
    await page.click('button[aria-label="移除 协议"]');
    await page.click("#rule-form [type=submit]");
    assert(!(await page.textContent("#proxy-rules")).includes("tcp"));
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
