let context = 0, discovery = 0, stream, reconnect, grants, backoff = 1000;
const observed = new Map(), samples = [];
const canRead = key => grants?.reads.includes(key);
const canWrite = key => grants?.writes.includes(key);
const clock = ms => new Date(ms).toLocaleTimeString();

function showGatewayRole(access) {
  grants = access;
  $("role").textContent = access?.role === "egress" ? "Egress" : access?.role === "ingress" ? "Ingress" : "";
  for (const tab of document.querySelectorAll(".tab")) {
    tab.hidden = tab.dataset.view !== "overview" && !canRead(tab.dataset.view);
    if (tab.hidden && tab.classList.contains("active")) selectView("overview");
  }
  $("new-subscription").hidden = !canWrite("subscriptions");
  $("telemetry").hidden = !canRead("metrics");
  $("recent").hidden = !canRead("events");
  $("session-peer").textContent = access?.role === "egress" ? "Ingress" : "Egress";
  $("session-extra").textContent = t(access?.role === "egress" ? "Usable paths" : "Generation");
}

function clearContext() {
  context++;
  state.sequence++;
  discovery++;
  clearTimeout(state.refreshTimer);
  clearTimeout(reconnect);
  stream?.abort();
  stream = reconnect = state.refreshTimer = null;
  backoff = 1000;
  observed.clear();
  samples.length = 0;
  showGatewayRole(null);
  resetDevices();
  syncPanel.reset();
  resetEgresses();
  for (const dialog of document.querySelectorAll("dialog")) {
    dialog.close();
    dialog.querySelector("form")?.reset();
  }
  state.events = [];
  resetListenerDraft();
  state.generation = null;
  state.lastEventId = "";
  // These fields are constructed once. Clear their defaults as well as values,
  // while retaining the form for the next signed-in actor.
  for (const input of document.querySelectorAll("#rule-form textarea")) {
    input.defaultValue = input.value = "";
  }
  $("rule-search").value = $("rule-summary").textContent = "";
  $("proxy-tags").replaceChildren();
  document.querySelectorAll("#rule-form .token").forEach(token => token.remove());
  routing = {};
  editing = null;
  document.querySelectorAll("tbody, .freshness, #egress-rules, #proxy-rules, #rule-egresses, #proxy-listener-select, #device-info, #device-actions").forEach(el => el.replaceChildren());
  document.querySelectorAll("#view-proxy dd, .metric strong, .telemetry-grid dd, #wire-rate").forEach(el => el.textContent = "—");
  for (const id of ["node-id", "rules-source", "device-search", "device-filter"]) $(id).value = "";
  for (const id of ["card-identity","device-owner","device-error","card-error","rule-error","readiness","proxy-hint","trend-summary","stream-health","notice","snapshot-time"]) $(id).textContent = "";
  for (const id of ["card-qr","trend"]) $(id).getContext("2d").clearRect(0,0,$(id).width,$(id).height);
  $("notice").hidden = $("card-output").hidden = $("proxy-form").hidden = true;
  for (const name of ["control","runtime","path"]) setStatus(name,"unknown");
  rulesMessage("");
  updateRulesControls();
}

function accessLost() {
  clearContext();
  $("discovery").textContent = t("Access denied. Check the token and permissions.");
  $("authenticate").focus();
}

function markStale(key, reason) {
  const panel = $(key + "-health");
  const last = observed.get(key)?.success;
  const retry = document.createElement("button");
  retry.className = "button small secondary";
  retry.textContent = t("Retry");
  retry.onclick = refreshAll;
  panel.classList.add("failed");
  panel.replaceChildren((last ? t("Stale") + " · " + t("Last refresh") + " " + clock(last) : t("Unknown")) + " · " + reason,retry);
  if (key === "status") {
    state.generation = null;
    for (const name of ["control","runtime","path"]) setStatus(name,last ? "stale" : "unknown");
    $("readiness").textContent = t("Current state unavailable");
  }
  if (key === "egresses") resetEgresses();
  if (key === "sync") syncPanel.reset();
  if (key === "metrics") samples.length = 0;
  if (key === "proxy") $("proxy-form").hidden = true;
  if (key === "devices") {
    $("enrollment-next").hidden = true;
    $("device-add").disabled = $("card-open").disabled = true;
    $("device-list").inert = $("invite-list").inert = true;
  }
}

async function observe(key, load, render) {
  const entry = {success:observed.get(key)?.success};
  observed.set(key,entry);
  const panel = $(key + "-health");
  if (!entry.success) panel.textContent = t("Loading…");
  try {
    const data = await load();
    if (entry !== observed.get(key)) return;
    render(data);
    entry.success = Date.now();
    panel.classList.remove("failed");
    panel.textContent = t("Last refresh") + " " + clock(entry.success);
    if ([data.freshness,data.runtime_snapshot?.state,data.runtime?.freshness].some(s => ["stale","unavailable"].includes(s))) markStale(key,t("Service reports stale data"));
    return data;
  } catch (error) {
    if (entry !== observed.get(key)) return;
    if (error.status === 403) {
      entry.success = null;
      if (key === "status") return accessLost();
      if (key === "devices") resetDevices();
      if (key === "listeners") {
        resetListenerDraft();
        $("proxy-listener-select").replaceChildren();
      }
      if (key === "metrics") {
        for (const id of ["capacity","wire-rate","admission","observed","trend-summary"]) $(id).textContent = "—";
        $("trend").getContext("2d").clearRect(0,0,$("trend").width,$("trend").height);
      }
      document.querySelectorAll("#view-" + key + " tbody, #view-" + key + " dd").forEach(el => el.replaceChildren());
    }
    markStale(key,error.message);
  }
}

function selectView(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    tab.classList.toggle("active",tab.dataset.view === name);
    if (tab.dataset.view === name) tab.setAttribute("aria-current","page");
    else tab.removeAttribute("aria-current");
  }
  document.querySelectorAll(".view").forEach(view => view.classList.toggle("active",view.id === "view-" + name));
  $("menu").setAttribute("aria-expanded","false");
  $("tabs").classList.remove("expanded");
}

async function readTable(path) {
  const items = [], seen = new Set();
  let token;
  do {
    const page = await api("/api/v1/" + path + "?page_size=1000" + (token ? "&page_token=" + encodeURIComponent(token) : ""));
    if (!Array.isArray(page.items)) throw new Error(t("Invalid response"));
    items.push(...page.items);
    token = page.next_page_token;
    if (token && (seen.size >= 63 || seen.has(token))) throw new Error(t("Incomplete inventory"));
    seen.add(token);
  } while (token);
  return {items};
}

function loadSnapshots() {
  const view = document.querySelector(".tab.active").dataset.view;
  const tables = {nodes:renderNodes, subscriptions:renderSubscriptions, sessions:renderSessions,
    listeners:renderListeners, connections:renderConnections, paths:renderPaths};
  const status = canRead("status") ? observe("status", () => api("/api/v1/status"), renderStatus) : null;
  if (canRead("metrics") && view === "overview") observe("metrics", () => api("/api/v1/metrics/snapshot"), renderMetrics);
  if (tables[view] && canRead(view)) observe(view, () => readTable(view === "paths" ? "metrics/paths" : view), tables[view]);
  if (view === "sync") syncPanel.refresh();
  if (view === "proxy") {
    if (canRead("listeners")) observe("listeners", () => readTable("listeners"), renderListeners);
    observe("proxy", () => api("/api/v1/system-proxy"), renderProxy);
  }
  if (view === "egresses" && canWrite("egresses")) observe("egresses", () => api("/api/v1/egresses"), renderEgresses);
  if (view === "devices" && status) {
    const sequence = ++state.sequence;
    observe("devices", async () => {
      const current = await status;
      if (!current) throw new Error(t("Current state unavailable"));
      return refreshDevices(current,sequence);
    }, () => {});
  }
  if (view === "rules") {
    observe("proxy-runtime", () => api("/api/v1/proxy-rules/runtime"), renderProxyRuleRuntime);
    if (!routing.revision && !routing.busy) rulesRequest("load");
  }
}

async function refreshAll() {
  const attempt = ++discovery;
  try {
    const access = await api("/api/v1/capabilities");
    if (attempt !== discovery) return;
    if (!["ingress","egress"].includes(access.role) || !access.context ||
        !Array.isArray(access.reads) || !Array.isArray(access.writes)) throw new Error(t("Invalid response"));
    if (grants && JSON.stringify(access) !== JSON.stringify(grants)) clearContext();
    showGatewayRole(access);
    $("discovery").textContent = canRead("status") ? "" : t("Status access unavailable");
    loadSnapshots();
    if (canRead("events") && !stream && !reconnect) connectEvents();
  } catch (error) {
    if (attempt !== discovery) return;
    if ([404,405,501].includes(error.status)) {
      if (grants && grants.role !== "unknown") clearContext();
      showGatewayRole({role:"unknown",reads:["status"],writes:[]});
      $("discovery").textContent = t("Older gateway. Status only. Upgrade to manage resources.");
      loadSnapshots();
      return;
    }
    $("discovery").textContent = t("Discovery failed") + " · " + error.message;
    for (const key of observed.keys()) markStale(key,error.message);
  }
}

function scheduleRefresh() {
  if (!state.refreshTimer) state.refreshTimer = setTimeout(() => {
    state.refreshTimer = null;
    refreshAll();
  }, 1500);
}

function renderPaths(data) {
  const body = $("paths-body");
  if (!data.items.length) return emptyRow(body,6);
  body.replaceChildren();
  for (const item of data.items) {
    const row = body.insertRow();
    for (const field of ["session_id","path_id","state","rtt_ms","loss_ppm","throughput_bps"]) cell(row,item[field]);
  }
}

function renderMetrics(data) {
  const e = data.egress || {};
  const speed = value => Number.isFinite(value) ? (value/1e6).toLocaleString(undefined,{maximumFractionDigits:3}) + " Mbit/s" : "—";
  const time = data.captured_at_ms;
  const rate = e.current_wire_rate_bps;
  $("wire-rate").textContent = speed(rate);
  $("capacity").textContent = speed(e.effective_capacity_bps);
  $("observed").textContent = time ? clock(time) : "—";
  $("admission").textContent = e.admission_allowed != null
    ? (e.admission_allowed ? t("Allowed") : t("Denied") + " · " + text(e.admission_reason))
    : e.admission_denied == null ? "—" : t("Denied") + " · " + e.admission_denied;
  if (!time || !Number.isFinite(rate) || data.freshness !== "fresh" || samples.at(-1)?.time > time) samples.length = 0;
  else if (samples.at(-1)?.time !== time) samples.push({time,rate});
  if (samples.length > 60) samples.shift();
  const canvas = $("trend");
  const ctx = canvas.getContext("2d");
  ctx.clearRect(0,0,canvas.width,canvas.height);
  const peak = Math.max(...samples.map(item => item.rate),0);
  if (samples.length < 2) {
    $("trend-summary").textContent = t("Waiting for comparable observations");
    return;
  }
  const from = samples[0].time;
  ctx.beginPath();
  ctx.strokeStyle = getComputedStyle(canvas).color;
  ctx.lineWidth = 4;
  samples.forEach(item => ctx.lineTo((item.time-from)/(time-from)*canvas.width,canvas.height-4-(canvas.height-8)*item.rate/(peak || 1)));
  ctx.stroke();
  $("trend-summary").textContent = clock(from) + " – " + clock(time) + " · " + t("Peak") + " " + speed(peak);
}
