const state = {
  generation: null,
  sequence: 0,
  listeners: [],
  events: [],
  lastEventId: "",
  refreshTimer: null,
};

const $ = (id) => document.getElementById(id);
const tokenInput = $("token");
let credential = sessionStorage.getItem("pathchord-token") || "";

function authHeaders() {
  const token = credential;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function requestId() {
  return crypto.randomUUID ? crypto.randomUUID().replaceAll("-", "") : `${Date.now()}${Math.random()}`.replace(".", "");
}

function showNotice(message, type = "") {
  const notice = $("notice");
  notice.textContent = t(message);
  notice.className = `notice ${type}`.trim();
  notice.hidden = false;
  clearTimeout(showNotice.timer);
  showNotice.timer = setTimeout(() => { notice.hidden = true; }, 5000);
}

async function api(path, options = {}, includeEnvelope = false) {
  if (options.body !== undefined && state.generation === null &&
      /^\/api\/v1\/(nodes|subscriptions|system-proxy)\b/.test(path)) {
    throw new Error(t("Current state unavailable"));
  }
  const headers = {
    Accept: "application/json",
    ...authHeaders(),
    ...(options.headers || {}),
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    headers["X-Request-ID"] = requestId();
    if (state.generation !== null && !path.startsWith("/api/v1/sync/")) headers["X-PathChord-Generation"] ??= String(state.generation);
  }
  const scope = context;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  let response, envelope;
  try {
    response = await fetch(path, { ...options, headers, cache:"no-store", signal:controller.signal });
    envelope = await response.json().catch(() => null);
  } finally {
    clearTimeout(timeout);
    if (scope !== context) throw new Error(t("Access changed"));
  }
  if (response.status === 401 || (response.status === 403 &&
      (path === "/api/v1/capabilities" || path.startsWith("/api/v1/rules")))) accessLost();
  if (!envelope) throw Object.assign(new Error(`HTTP ${response.status}`),{status:response.status});
  if (!response.ok || envelope.ok === false) {
    const error = envelope.error || {};
    throw Object.assign(new Error(error.message || error.code || `HTTP ${response.status}`), { status: response.status, reason: error.details?.reason });
  }
  const applied = envelope.result?.applied_generation?.value;
  if (!path.startsWith("/api/v1/sync/") && Number.isInteger(applied) && grants?.role === "ingress") state.generation = applied;
  return includeEnvelope ? envelope : (envelope.result ?? envelope);
}

function text(value, fallback = "-") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}

const displayKey = "pathchord.io/display-name";
function displayName(metadata) {
  return metadata.annotations?.[displayKey] || metadata.name;
}

function validDisplay(value) {
  return !!value && !/\p{Cc}/u.test(value) && new TextEncoder().encode(value).length <= 256;
}

function qualifiedId(name, namespace) {
  return !namespace || namespace === "default" ? name : "@" + new TextEncoder().encode(namespace).length + ":" + namespace + "/" + name;
}

function resourceName(item, kind) {
  const id = item.id || qualifiedId(item.name, item.namespace);
  const alias = kind && routing.displayNames?.find(r => r.kind === kind && r.id === id)?.displayName;
  const name = alias || item.display_name || displayName(item);
  if (!name) return id;
  return item.namespace && item.namespace !== "default" ? item.namespace + "/" + name : name;
}

function egressLabel(name, namespace) {
  return resourceName({name, id:qualifiedId(name,namespace)}, "Egress");
}

function tags(values, tone = "") {
  const fragment = document.createDocumentFragment();
  const list = Array.isArray(values) ? values : Object.entries(values || {}).map(([key, value]) => `${key}=${value}`);
  if (!list.length) {
    const span = document.createElement("span");
    span.className = "muted";
    span.textContent = t("None");
    return span;
  }
  list.forEach((value) => {
    const span = document.createElement("span");
    span.className = `tag ${tone}`.trim();
    span.textContent = value;
    fragment.append(span);
  });
  return fragment;
}

function stateClass(value) {
  const normalized = String(value || "").toLowerCase();
  if (["running", "fresh", "connected", "up", "active", "healthy", "enabled", "open"].includes(normalized)) return "good";
  if (["stale", "degraded", "queued", "refreshing", "draining"].includes(normalized)) return "warn";
  if (["down", "failed", "stopped", "disabled", "reset", "closed"].includes(normalized)) return "bad";
  return "";
}

function setStatus(prefix, value) {
  $(`${prefix}-state`).textContent = t(text(value, "Unknown"));
  $(`${prefix}-dot`).className = `dot ${stateClass(value) || "neutral"}`;
}

function emptyRow(body, columns, label = "No resources") {
  body.replaceChildren();
  const row = body.insertRow();
  const cell = row.insertCell();
  cell.colSpan = columns;
  cell.className = "empty";
  cell.textContent = t(label);
}

function cell(row, content, className = "") {
  const value = row.insertCell();
  value.dataset.label = row.closest("table").tHead.rows[0].cells[value.cellIndex]?.textContent || "";
  if (content instanceof Node) value.append(content); else value.textContent = text(content);
  if (className) value.className = className;
  return value;
}

function renderStatus(status) {
  const host = status.runtime;
  const egress = Number.isInteger(status.authorization_generation);
  const sessions = egress ? host?.active_sessions : status.sessions;
  const paths = egress ? host?.active_paths : status.ready_paths;
  const ready = egress ? host?.listeners_ready : status.runtime_snapshot?.listeners_ready;
  setStatus("control",egress ? "running" : status.control_plane?.state);
  setStatus("runtime",egress ? host?.freshness : status.runtime_snapshot?.state);
  const available = sessions > 0 && paths > 0 && (egress ? host.running : status.runtime_snapshot?.data_plane === "fresh");
  setStatus("path", available ? "connected" : sessions === 0 ? "idle" : sessions > 0 ? "degraded" : "unknown");
  $("readiness").textContent = t("Listeners") + " · " + t(ready == null ? "Unknown" : ready ? "Ready" : "Not ready");
  state.generation = status.configuration_generation ?? null;
  $("metric-sessions").textContent = sessions ?? "—";
  $("metric-paths").textContent = paths ?? "—";
  $("metric-streams").textContent = (egress ? host?.active_streams : status.streams) ?? "—";
  $("metric-targets").textContent = (egress ? host?.active_target_connections : status.target_connections) ?? "—";
  $("snapshot-time").textContent = egress ? "Egress " + status.egress_id + " · " + t("Authorization generation") + " " + status.authorization_generation
    : t("Configuration generation") + " " + text(state.generation) + " · " + t("Observation generation") + " " + text(status.observation_generation);
}

function renderNodes(result) {
  const body = $("nodes-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 6, "No nodes");
  body.replaceChildren();
  items.forEach((item) => {
    const row = body.insertRow();
    cell(row, resourceName(item, "TransitProxy"), "mono");
    cell(row, tags(item.admin?.labels));
    cell(row, tags(item.admin?.tags || [], "blue"));
    const diagnostic = item.observed?.diagnostic;
    const stateText = item.observed?.state || "unknown";
    const quota = item.observed?.quota;
    const remaining = Number.isFinite(quota?.remaining_ratio) ? `, ${(quota.remaining_ratio * 100).toFixed(1)}% remaining` : "";
    const multiplier = item.observed?.billing?.traffic_multiplier_basis_points;
    const billing = Number.isFinite(multiplier) ? `, ×${multiplier / 10000}` : "";
    cell(row, diagnostic ? `${stateText}: ${diagnostic.message} ${(diagnostic.fields || []).join(", ")}` : `${stateText}${remaining}${billing}`, diagnostic ? "state bad" : "muted");
    cell(row, item.generation, "mono");
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const button = document.createElement("button");
    button.className = "button secondary small";
    button.type = "button";
    button.textContent = t("Edit");
    button.dataset.node = item.id;
    button.addEventListener("click", () => openNodeDialog(item));
    if (canWrite("nodes")) actions.append(button);
    cell(row, actions);
  });
}

function renderSessions(result) {
  const body = $("sessions-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 5, "No active sessions");
  body.replaceChildren();
  items.forEach((item) => {
    const row = body.insertRow();
    cell(row, item.session_id, "mono");
    cell(row, grants.role === "egress" ? item.ingress_id : resourceName({id:item.egress_id}, "Egress"));
    cell(row, t(item.state), `state ${stateClass(item.state)}`);
    cell(row, item.ready_path_count);
    cell(row, grants.role === "egress" ? item.usable_path_count : item.admission_generation, "mono");
  });
}

function renderConnections(result) {
  const body = $("connections-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 6, "No live connections");
  body.replaceChildren();
  items.forEach((item) => {
    const row = body.insertRow();
    cell(row, item.connection_id, "mono");
    const decision = item.matched_rule ? `${text(item.route_kind)} · ${item.matched_rule}${item.selected_node_id ? ` · ${item.selected_node_id}` : ""}` : "—";
    cell(row, decision, item.matched_rule ? "mono" : "muted");
    cell(row, `${text(item.session_id)} / ${text(item.stream_id)}`, "mono");
    cell(row, t(item.state), `state ${stateClass(item.state)}`);
    cell(row, item.target ?? item.target_redaction_reason ?? "Redacted", item.target ? "" : "muted");
    cell(row, `${item.bytes_sent || 0} up / ${item.bytes_received || 0} down`, "mono");
  });
}

// The runtime projection omits authentication details and other private fields.
// For existing listeners export only the changed spec.bind, never a replacement.
const listenerDraft = $("listener-draft");
function resetListenerDraft() {
  state.listeners = [];
  $("listener-source").length = 1;
  $("listener-source").selectedIndex = 0;
  selectListener();
}

function previewListener() {
  const existing = $("listener-source").value !== "";
  const name = $("listener-name");
  const kind = $("listener-kind").value;
  const bind = $("listener-host").value + ":" + $("listener-port").valueAsNumber;
  name.setCustomValidity(!existing && state.listeners.some(item => item.id === name.value)
    ? t("Listener ID already in use") : "");
  $("listener-instructions").textContent = existing
    ? t("Replace only bind under the selected listener’s spec. Keep authentication and other fields.")
    : t("New loopback listener without authentication. Any local user can connect.");
  const lines = existing ? [] : [
    "apiVersion: pathchord.io/v1", "kind: Listener", "metadata:",
    "  name: " + JSON.stringify(name.value), "spec:", "  type: " + kind,
    "  platform: any", "  authentication: disabled",
    "  protocols: " + (kind === "http" ? "[tcp]" : "[tcp, udp]")
  ];
  lines.push((existing ? "" : "  ") + "bind: " + JSON.stringify(bind));
  $("listener-yaml").textContent = listenerDraft.matches(":valid") ? lines.join("\n") + "\n" : "";
}

function selectListener() {
  const source = $("listener-source");
  const item = state.listeners.find(item => item.id === source.value);
  $("listener-name").disabled = $("listener-kind").disabled = !!item;
  $("listener-name").value = item ? item.id : "local-proxy";
  $("listener-kind").value = item ? item.kind.toLowerCase() : "mixed";
  const bind = item ? item.bind : "127.0.0.1:7890";
  $("listener-host").value = bind.slice(0, bind.lastIndexOf(":"));
  $("listener-port").value = bind.slice(bind.lastIndexOf(":") + 1);
  previewListener();
}

listenerDraft.oninput = previewListener;
$("listener-source").onchange = selectListener;
listenerDraft.onsubmit = event => {
  event.preventDefault();
  previewListener();
  if (!listenerDraft.reportValidity()) return;
  const link = document.createElement("a");
  link.download = $("listener-source").value ? "bind-fragment.yaml" : "listener.yaml";
  link.href = URL.createObjectURL(new Blob([$("listener-yaml").textContent], {type: "application/yaml"}));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
};

function renderListeners(result) {
  const body = $("listeners-body");
  const items = result.items || [];
  state.listeners = items;
  if (!items.length) emptyRow(body, 5, "No listeners"); else {
    body.replaceChildren();
    items.forEach((item) => {
      const row = body.insertRow();
      cell(row, resourceName(item, "Listener"), "mono");
      cell(row, item.kind);
      const address = document.createElement("code");
    address.textContent = text(item.bind);
    cell(row, address, "mono");
      cell(row, t(item.state), `state ${stateClass(item.state)}`);
      cell(row, tags(item.allowed_sources || []));
    });
  }
  const source = $("listener-source");
  const selected = source.value;
  source.length = 1;
  for (const item of items) {
    if (/^(mixed|socks5|http)$/i.test(item.kind) && /^(127\.0\.0\.1|\[::1\]):\d+$/.test(item.bind))
      source.add(new Option(resourceName(item, "Listener") + " · " + item.bind, item.id));
  }
  source.value = selected;
  if (selected && !source.value) {
    source.selectedIndex = 0;
    selectListener();
  } else previewListener();
  const select = $("proxy-listener-select");
  select.replaceChildren();
  items.filter((item) => ["http", "socks5", "mixed"].includes(String(item.kind).toLowerCase())).forEach((item) => {
    const option = document.createElement("option");
    option.value = item.id;
    option.textContent = `${resourceName(item)} (${item.bind})`;
    select.append(option);
  });
}

function renderSubscriptions(result) {
  const body = $("subscriptions-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 7, "No subscriptions");
  body.replaceChildren();
  items.forEach((item) => {
    const row = body.insertRow();
    cell(row, resourceName(item, "Subscription"), "mono");
    cell(row, item.source_type);
    cell(row, item.source?.user_agent || "clash.meta", "mono");
    cell(row, t(item.state), `state ${stateClass(item.state)}`);
    cell(row, item.revision, "mono");
    cell(row, item.last_error, item.last_error ? "state bad" : "muted");
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const refresh = document.createElement("button");
    refresh.className = "button secondary small";
    refresh.type = "button";
    refresh.textContent = t("Refresh");
    refresh.addEventListener("click", () => mutateSubscription(item.id, "refresh", item.revision));
    const remove = document.createElement("button");
    remove.className = "button danger small";
    remove.type = "button";
    remove.textContent = t("Delete");
    remove.addEventListener("click", () => mutateSubscription(item.id, "delete"));
    if (canWrite("subscriptions")) actions.append(refresh, remove);
    cell(row, actions);
  });
}

function renderProxy(result) {
  const manual = result.activation_available !== true;
  $("proxy-owner").textContent = text(result.owner_scope);
  $("proxy-enabled").textContent = t(result.enabled ? result.effect_verified ? "Enabled" : "Unverified" : manual ? "Manual" : "Disabled");
  $("proxy-form").hidden = !canWrite("proxy") || (manual);
  $("proxy-form").querySelector('[type="submit"]').disabled = manual;
  $("proxy-hint").textContent = manual ? t("Use the address under Listeners for manual setup. Only the local owner can restore proxy settings.") : "";
  const listener = state.listeners.find((item) => item.id === result.listener_id);
  $("proxy-listener").textContent = text(listener ? resourceName(listener) : result.listener_id, "None");
  $("proxy-effect").textContent = text(result.platform_effect);
  $("proxy-restoration").textContent = text(result.restoration_state);
}

function renderEvents() {
  const body = $("events-body");
  if (!state.events.length) return emptyRow(body, 4, "No recent events");
  body.replaceChildren();
  state.events.slice(-20).reverse().forEach((item) => {
    const row = body.insertRow();
    cell(row, item.id, "mono");
    cell(row, item.type);
    cell(row, item.resource_id, "mono");
    cell(row, item.generation?.value ?? item.generation, "mono");
  });
}

function parsePairs(value) {
  const result = {};
  value.split(",").map((entry) => entry.trim()).filter(Boolean).forEach((entry) => {
    const index = entry.indexOf("=");
    if (index > 0) result[entry.slice(0, index).trim()] = entry.slice(index + 1).trim();
  });
  return result;
}

function parseList(value) { return value.split(",").map((item) => item.trim()).filter(Boolean); }

function openNodeDialog(item) {
  $("node-id").value = item.id;
  $("node-label-set").value = "";
  $("node-label-remove").value = "";
  $("node-tag-add").value = "";
  $("node-tag-remove").value = "";
  $("node-dialog").showModal();
}

$("node-form").addEventListener("submit", async (event) => {
  if (event.submitter?.value === "cancel") return;
  event.preventDefault();
  const nodeId = $("node-id").value;
  try {
    const set = parsePairs($("node-label-set").value);
    const remove = parseList($("node-label-remove").value);
    if (Object.keys(set).length || remove.length) {
      await api(`/api/v1/nodes/${encodeURIComponent(nodeId)}/labels`, { method: "PATCH", body: JSON.stringify({ set, remove }) });
    }
    const add = parseList($("node-tag-add").value);
    const removeTags = parseList($("node-tag-remove").value);
    if (add.length || removeTags.length) {
      await api(`/api/v1/nodes/${encodeURIComponent(nodeId)}/tags`, { method: "PATCH", body: JSON.stringify({ add, remove: removeTags }) });
    }
    $("node-dialog").close();
    showNotice("Node metadata updated", "success");
    await refreshAll(true);
  } catch (error) { showNotice(error.message, "error"); }
});

$("new-subscription").addEventListener("click", () => $("subscription-dialog").showModal());
$("subscription-form").addEventListener("submit", async (event) => {
  if (event.submitter?.value === "cancel") return;
  event.preventDefault();
  try {
    const display = $("subscription-name").value.trim();
    if (!validDisplay(display)) throw new Error(t("Invalid display name"));
    await api("/api/v1/subscriptions", {
      method: "POST",
      body: JSON.stringify({
        id: $("subscription-id").value.trim() || "sub-" + requestId(),
        display_name: display,
        enabled: $("subscription-enabled").checked,
        source: {
          type: $("subscription-type").value,
          url: $("subscription-url").value.trim(),
          credentials_ref: $("subscription-credentials").value.trim() || null,
          user_agent: $("subscription-user-agent").value || null,
        },
        refresh: {
          interval_seconds: Number($("subscription-interval").value),
          timeout_seconds: Number($("subscription-timeout").value),
          max_attempts: Number($("subscription-attempts").value),
          backoff_seconds: Number($("subscription-backoff").value),
        },
        cache: $("subscription-cache-path").value.trim() ? {
          path: $("subscription-cache-path").value.trim(),
          max_age_seconds: Number($("subscription-cache-age").value),
        } : null,
      }),
    });
    $("subscription-dialog").close();
    $("subscription-form").reset();
    showNotice("Subscription created", "success");
    await refreshAll(true);
  } catch (error) { showNotice(error.message, "error"); }
});

async function mutateSubscription(id, action, revision) {
  if (action === "delete" && !confirm(id + "\n" + t("Delete this subscription and remove its managed nodes?"))) return;
  try {
    const path = `/api/v1/subscriptions/${encodeURIComponent(id)}${action === "refresh" ? "/refresh" : ""}`;
    await api(path, { method: action === "refresh" ? "POST" : "DELETE", body: JSON.stringify(action === "refresh" ? { revision } : {}) });
    showNotice(`Subscription ${action === "refresh" ? "refresh queued" : "deleted"}`, "success");
    await refreshAll(true);
  } catch (error) { showNotice(error.message, "error"); }
}

$("proxy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  try {
    await api("/api/v1/system-proxy/enable", { method: "POST", body: JSON.stringify({ listener_id: $("proxy-listener-select").value }) });
    await refreshAll(true);
  } catch (error) { showNotice(error.message, "error"); }
});
$("proxy-disable").addEventListener("click", async () => {
  try {
    await api("/api/v1/system-proxy/disable", { method: "POST", body: JSON.stringify({}) });
    showNotice("System proxy disabled", "success"); await refreshAll(true);
  } catch (error) { showNotice(error.message, "error"); }
});

// Rule drafts have their own revision. Runtime/SSE refreshes never replace a draft.
const ruleEndpoint = "/api/v1/rules";
const matchFields = {
  targetHosts: ["Exact hosts or IP addresses", "example.org"],
  targetPorts: ["Target ports", "443"],
  protocols: ["Protocols", "tcp or udp"],
  listenerRefs: ["Listeners", "local"],
  targetNetworks: ["Destination networks", "192.0.2.0/24"],
  sourceNetworks: ["Source networks", "192.0.2.0/24"],
  flowTags: ["Flow tags", "work"],
  authenticationIdentities: ["Authentication identities", "user"],
  processExecutables: ["Process executables", "/usr/bin/example"],
  targetGeoSites: ["GeoSite sets", "example@work"],
  targetGeoIps: ["GeoIP sets", "private"],
};
const selectorFields = {
  labels: ["Labels", "region=jp"],
  tags: ["Tags", "work"],
  capabilities: ["Capabilities", "tcp or udp"],
};
const actions = {
  EgressRule: { egressRef: "Named Egress", egressSelector: "Egress selector", none: "Continue to ordinary proxies" },
  ProxyRule: { any: "Any eligible proxy", select: "Proxy selector", direct: "Direct" },
};
let routing = {};
let editing;

function rulesMessage(message, type = "") {
  $("rules-status").textContent = t(message);
  $("rules-status").className = `state ${type}`;
}

function updateRulesControls() {
  const { busy, revision, dirty, mode, editable } = routing;
  const ready = !busy && !!revision && !editing;
  $("rules-reload").disabled = !!busy || !!editing;
  $("rules-save").disabled = !ready || !editable || !dirty || routing.conflict;
  $("rules-validate").disabled = !ready;
  $("rules-state").textContent = t(!revision ? "Not loaded" : !editable ? "Read only" : dirty ? "Unsaved changes" : "Saved");
  $("rules-state").className = dirty ? "state warn" : "state";
  for (const name of ["visual", "yaml"]) {
    $(`rules-${name}`).disabled = !ready;
    $(`rules-${name}`).setAttribute("aria-pressed", String(mode === name));
    $(`rules-${name}-pane`).hidden = !revision || mode !== name;
  }
  $("rules-source").readOnly = !ready || !editable;
  $("rule-browser").querySelectorAll("button, select, #fallback-name").forEach((field) => {
    field.disabled = busy || !editable || (!!editing && !field.matches(".edit-rule, #add-egress-rule, #add-proxy-rule"));
  });
}

function changedRules() {
  routing.dirty = true;
  routing.convert = true;
  if (routing.mode === "visual") renderRules();
  if (!routing.conflict) rulesMessage("Validate this draft or save to apply changes.");
  updateRulesControls();
}

function ruleAction(spec, kind) {
  if (kind === "EgressRule") return spec.egressRef ? "egressRef" : spec.egressSelector ? "egressSelector" : "none";
  return spec.proxy === "direct" ? "direct" : typeof spec.select === "object" && spec.select ? "select" : "any";
}

function summaryFields(spec, fields) {
  return Object.entries(spec || {}).map(([key, values]) => {
    const entries = Array.isArray(values) ? values : Object.entries(values).map(([k, v]) => `${k}=${v}`);
    return `${t(fields[key]?.[0] || key)} · ${entries.join(", ")}`;
  }).join(" / ");
}

function filterRules() {
  const query = $("rule-search").value.trim().toLowerCase();
  for (const list of document.querySelectorAll(".rule-list")) {
    for (const row of list.querySelectorAll(".rule-row")) row.hidden = !row.dataset.search.includes(query);
    list.querySelector(".no-results")?.remove();
    if (!list.querySelector(".rule-row:not([hidden]), .empty")) {
      list.append(ruleText("p", "empty no-results", t("No matching rules")));
    }
  }
}
$("rule-search").oninput = filterRules;

async function setProxyRuleRuntime(ruleId, nodeId, generation) {
  const path = `/api/v1/proxy-rules/runtime/${encodeURIComponent(ruleId)}/${nodeId ? "pin" : "unpin"}`;
  await api(path, { method: "POST", body: JSON.stringify({ rule_id: ruleId, node_id: nodeId || null, observed_generation: generation, request_key: requestId() }) });
  showNotice(nodeId ? "Proxy rule pinned" : "Proxy rule restored to automatic selection", "success");
  loadSnapshots();
}

function renderProxyRuleRuntime(result) {
  const body = $("proxy-runtime-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 6, "No ordinary proxy rule runtime state");
  body.replaceChildren();
  for (const item of items) {
    const row = body.insertRow();
    const id = item.rule_id || item.id || item.name;
    const rule = routing.rules?.find(r => r.kind === "ProxyRule" && qualifiedId(r.metadata.name, r.metadata.namespace) === id);
    cell(row, rule ? resourceName(rule.metadata) : id, "mono");
    const pinned = item.selection_mode === "pinned" || item.pinned_node_id;
    cell(row, pinned ? "Pinned" : "Automatic", `state ${pinned ? "warn" : "good"}`);
    cell(row, item.selected_node_id || item.pinned_node_id || "—", "mono");
    const eligible = Array.isArray(item.eligible_node_ids) ? item.eligible_node_ids : (item.candidates || []);
    cell(row, eligible.length ? eligible.join(", ") : "—", "mono");
    cell(row, item.cleared_reason || item.state || "ready", stateClass(item.state || "ready"));
    const actions = document.createElement("div"); actions.className = "row-actions";
    if (canWrite("nodes")) {
      if (pinned) {
        const unpin = document.createElement("button"); unpin.className = "button secondary small"; unpin.type = "button"; unpin.textContent = t("Restore automatic");
        unpin.onclick = () => setProxyRuleRuntime(item.rule_id || item.id, null, result.generation ?? state.generation); actions.append(unpin);
      }
      for (const node of eligible) {
        if (node === (item.selected_node_id || item.pinned_node_id)) continue;
        const pin = document.createElement("button"); pin.className = "button secondary small"; pin.type = "button"; pin.textContent = `${t("Pin")} ${node}`;
        pin.onclick = () => setProxyRuleRuntime(item.rule_id || item.id, node, result.generation ?? state.generation); actions.append(pin);
      }
    }
    cell(row, actions);
  }
}

function renderRules() {
  for (const [kind, id] of [["EgressRule", "egress-rules"], ["ProxyRule", "proxy-rules"]]) {
    const list = $(id);
    list.replaceChildren();
    const rows = routing.rules.filter((rule) => rule.kind === kind).sort((a, b) => a.spec.order - b.spec.order);
    if (!rows.length) list.append(ruleText("p", "empty", t(kind === "EgressRule" ? "No Egress rules" : "No ordinary proxy rules")));
    rows.forEach((rule, i) => {
      const { metadata, spec } = rule;
      const action = ruleAction(spec, kind);
      const row = ruleText("div", "rule-row");
      const name = resourceName(metadata);
      const conditions = ruleText("div", "rule-conditions");
      conditions.append(ruleText("strong", "", name), ruleText("p", "", summaryFields(spec.match, matchFields) || t("All traffic")));
      const target = ruleText("div", "rule-target");
      const destination = spec.egressRef ? egressLabel(spec.egressRef,metadata.namespace) : t(actions[kind][action]);
      target.append(ruleText("strong", "", destination));
      if (action === "select" || action === "egressSelector") target.append(ruleText("p", "", summaryFields(spec[action], selectorFields)));
      if (spec.require) target.append(ruleText("p", "", summaryFields(spec.require, selectorFields)));
      row.append(ruleText("span", "rule-order mono", spec.order), conditions, target);
      row.dataset.search = [metadata.name,spec.order, ...conditions.children, ...target.children].map(el => el.textContent ?? el).join(" ").toLowerCase();
      if (routing.editable) {
        const buttons = ruleText("div", "row-actions");
        function button(label, title, handler) {
          const b = ruleText("button", `button small ${label === "Delete" ? "danger" : "secondary"}`, label);
          b.type = "button";
          if (label === "Edit") b.classList.add("edit-rule");
          b.title = t(title);
          b.setAttribute("aria-label", `${t(title)} ${name}`);
          b.addEventListener("click", handler);
          buttons.append(b);
        }
        function move(from, to) {
          if (editing || routing.busy || from === to) return;
          const orders = rows.map(item => item.spec.order);
          const [item] = rows.splice(from, 1);
          rows.splice(to, 0, item);
          rows.forEach((item, index) => { item.spec.order = orders[index]; });
          changedRules();
        }
        if (rows.length > 1) {
          const handle = ruleText("span", "drag-handle", "⠿");
          handle.title = t("Drag to reorder");
          handle.draggable = true;
          handle.ondragstart = event => {
            if (editing || routing.busy) return event.preventDefault();
            list.dragged = rule;
            event.dataTransfer.effectAllowed = "move";
            event.dataTransfer.setData("text/plain", name);
          };
          handle.ondragend = () => { list.dragged = null; };
          row.firstChild.prepend(handle);
          row.ondragover = event => {
            if (!list.dragged) return;
            event.preventDefault();
            row.classList.add("drop-target");
          };
          row.ondragleave = () => row.classList.remove("drop-target");
          row.ondrop = event => {
            event.preventDefault();
            row.classList.remove("drop-target");
            const from = rows.indexOf(list.dragged);
            list.dragged = null;
            if (from >= 0) move(from, i);
          };
        }
        if (i) button("↑", "Move up", () => move(i, i - 1));
        if (i + 1 < rows.length) button("↓", "Move down", () => move(i, i + 1));
        button("Edit", "Edit", () => openRule(kind, rule));
        button("Delete", "Delete", () => {
          if (confirm(`Remove ${name} from the draft?`)) {
            routing.rules.splice(routing.rules.indexOf(rule), 1);
            changedRules();
          }
        });
        row.append(buttons);
      }
      list.append(row);
    });
  }
  const fallback = routing.rules.find((rule) => rule.kind === "FallbackPolicy");
  $("rules-fallback").value = fallback?.spec.action || "";
  $("fallback-name").value = fallback ? displayName(fallback.metadata) : "";
  filterRules();
}

function ruleText(type, className, value = "") {
  const el = document.createElement(type);
  el.className = className;
  el.textContent = type === "button" || type === "label" ? t(value) : value;
  return el;
}

async function rulesRequest(operation, switchTo) {
  const draft = routing;
  if (draft.busy) return;
  const read = operation === "load";
  const save = operation === "save";
  if (read && draft.dirty && !confirm(t("Discard unsaved rule changes and reload from the service?"))) return;
  draft.busy = true;
  updateRulesControls();
  rulesMessage(read ? "Loading rules…" : save ? "Saving…" : "Validating…");
  try {
    const content = draft.mode === "yaml" ? { yaml: $("rules-source").value } : { rules: draft.rules };
    const body = read ? undefined : JSON.stringify(save ? { ...content, revision: draft.revision } : content);
    if (body && new TextEncoder().encode(body).length > 65536) throw new Error("The JSON request exceeds 64 KiB.");
    const result = await api(read || save ? ruleEndpoint : `${ruleEndpoint}/preview`, {
      method: read ? "GET" : save ? "PUT" : "POST", body,
    });
    if (routing !== draft) return;
    if (read || save) {
      draft.revision = result.revision;
      draft.dirty = false;
      draft.conflict = false;
      draft.mode ||= "visual";
      draft.editable = result.editable;
      draft.egresses = result.egresses;
      draft.displayNames = result.displayNames;
    }
    // Preview never replaces the optimistic revision or the user's YAML text.
    if (read || save || draft.mode === "yaml") draft.rules = result.rules;
    if (read || save || draft.mode === "visual") $("rules-source").value = result.yaml;
    draft.convert = false;
    if (switchTo) draft.mode = switchTo;
    renderRules();
    if (draft.conflict) rulesMessage("The service changed. Copy your draft before reloading.", "bad");
    else if (!draft.editable) rulesMessage("Enable spec.web.editRules with tokenFile, restart Ingress and use rules:write on a supported source to edit.");
    else rulesMessage(read ? "Rules loaded." : save ? "Rules persisted. Check reload diagnostics for the active state." : "Valid draft. No changes saved.", "good");
  } catch (error) {
    if (routing !== draft) return;
    if (error.status === 409) draft.conflict = true;
    const reason = error.status === 401 || error.status === 403 || error.status === 404
      ? "Rules require an Ingress Web Gateway with spec.web.tokenFile and an authorized bearer token."
      : draft.conflict ? "Rules changed on the service. Copy your draft before reloading." : error.message;
    rulesMessage(reason, "bad");
  } finally {
    if (routing === draft) {
      draft.busy = false;
      updateRulesControls();
    }
  }
}

function switchRules(mode) {
  if (routing.mode === mode) return;
  if (routing.convert) return rulesRequest("preview", mode);
  routing.mode = mode;
  updateRulesControls();
}

// Keep each committed value separate so commas in paths or identities survive editing.
function tokenField(input, key, hint, title) {
  const wrap = ruleText("div", "tokens");
  const entry = document.createElement("input");
  entry.placeholder = hint;
  entry.setAttribute("aria-label", t(title));
  entry.autocomplete = "off";
  entry.spellcheck = false;
  wrap.append(entry);
  const split = value => value.split(["targetPorts", "targetHosts", "targetNetworks", "sourceNetworks"].includes(key)
    ? /[,，\n]/ : "\n").map(v => v.trim()).filter(Boolean);
  function draw() {
    wrap.querySelectorAll("button").forEach(el => el.remove());
    const values = input.value ? input.value.split("\n") : [];
    entry.placeholder = values.length ? "" : hint;
    values.forEach((value, index) => {
      const chip = ruleText("button", "token");
      chip.textContent = value + " ×";
      chip.type = "button";
      chip.setAttribute("aria-label", t("Remove") + " " + value);
      chip.onclick = () => {
        values.splice(index, 1);
        input.value = values.join("\n");
        draw();
        entry.focus();
        input.dispatchEvent(new Event("input", {bubbles:true}));
      };
      entry.before(chip);
    });
  }
  function commit(value = entry.value) {
    input.value = [input.value, ...split(value)].filter(Boolean).join("\n");
    entry.value = "";
    draw();
    input.dispatchEvent(new Event("input", {bubbles:true}));
  }
  entry.onkeydown = event => {
    if (event.key === "Enter" && !event.isComposing) {
      event.preventDefault();
      commit();
    }
  };
  entry.onpaste = event => {
    const text = event.clipboardData.getData("text");
    if (!text.includes("\n") && split(text).length < 2) return;
    event.preventDefault();
    commit(entry.value.slice(0, entry.selectionStart) + text + entry.value.slice(entry.selectionEnd));
  };
  entry.onblur = () => { if (entry.value) commit(); };
  input.hidden = true;
  input.refresh = () => { entry.value = ""; draw(); };
  input.pending = () => [input.value, ...split(entry.value)].filter(Boolean).join("\n");
  return wrap;
}

function buildFields(container, prefix, fields) {
  for (const [key, [title, hint]] of Object.entries(fields)) {
    const label = ruleText("label", "", title);
    const choices = key === "protocols" || key === "capabilities";
    const input = document.createElement(choices ? "div" : "textarea");
    input.id = `rule-${prefix}-${key}`;

    const group = ruleText("div", "rule-field");
    group.append(label);
    if (choices) {
      input.className = "protocol-options";
      input.setAttribute("role", "group");
      input.setAttribute("aria-label", t(title));
      for (const protocol of ["tcp", "udp"]) {
        const option = ruleText("label", "check", protocol.toUpperCase());
        const box = document.createElement("input");
        box.type = "checkbox";
        box.value = protocol;
        option.prepend(box);
        input.append(option);
      }
      label.replaceWith(ruleText("strong", "", t(title)));
      group.append(input);
    } else {
      if (key === "labels") {
        input.rows = 2;
        input.placeholder = hint;
        label.append(input);
      } else {
        if (prefix === "match") {
          const method = key.endsWith("Networks") ? "In network" : key.startsWith("targetGeo") ? "In set" : "Exact match";
          label.append(ruleText("span", "match-method", t(method)));
        }
        group.append(input, tokenField(input, key, hint, title));
      }
    }
    container.append(group);
    if (prefix === "match") {
      const add = new Option(t(title), key);
      add.id = "add-" + key;
      const remove = ruleText("button", "close", "Remove");
      remove.type = "button";
      remove.setAttribute("aria-label", t("Remove") + " " + t(title));
      group.prepend(remove);
      $("condition-options").append(add);
      add.activate = () => {
        group.hidden = false;
        add.hidden = true;
        group.querySelector("textarea:not([hidden]), input").focus();
      };
      remove.onclick = () => {
        if (!choices) { input.value = ""; input.refresh(); }
        group.querySelectorAll("input").forEach(box => { box.checked = false; });
        group.hidden = true;
        add.hidden = false;
        $("condition-options").focus();
        $("rule-form").dispatchEvent(new Event("input"));
      };
    }
  }
}

function showFields(prefix, fields, values) {
  for (const key of Object.keys(fields)) {
    const input = $(`rule-${prefix}-${key}`);
    const items = values?.[key] || [];
    const group = input.closest(".rule-field");
    if (input.matches(".protocol-options")) {
      input.querySelectorAll("input").forEach(box => { box.checked = items.includes(box.value); });
    } else {
      input.defaultValue = key === "labels"
        ? Object.entries(items).map(([k, v]) => `${k}=${v}`).join("\n")
        : items.join("\n");
      input.value = input.defaultValue;
      input.refresh?.();
    }
    if (prefix === "match") {
      group.hidden = !items.length;
      $("add-" + key).hidden = !group.hidden;
    }
  }
}

// Modify only changed keys, keeping fields that the form does not model intact.
function readFields(prefix, fields, previous) {
  const result = { ...previous };
  for (const key of Object.keys(fields)) {
    const input = $(`rule-${prefix}-${key}`);
    if (input.matches(".protocol-options")) {
      const selected = Array.from(input.querySelectorAll("input:checked"), box => box.value);
      const original = previous?.[key] || [];
      if (original.length === selected.length && original.every(value => selected.includes(value))) continue;
      if (selected.length) result[key] = selected; else delete result[key];
      continue;
    }
    const value = input.pending?.() ?? input.value;
    if (value === input.defaultValue) continue;
    const parts = value.split(key === "targetPorts" ? /[,\n]/ : "\n").map((v) => v.trim()).filter(Boolean);
    if (!parts.length) {
      delete result[key];
    } else if (key === "labels") {
      const labels = Object.create(null);
      for (const part of parts) {
        const eq = part.indexOf("=");
        const name = part.slice(0, eq).trim();
        if (eq < 1 || !name || Object.hasOwn(labels, name)) throw new Error("Use one unique label key=value per line.");
        labels[name] = part.slice(eq + 1).trim();
      }
      result[key] = labels;
    } else if (key === "targetPorts") {
      if (parts.some((v) => !/^\d+$/.test(v) || Number(v) < 1 || Number(v) > 65535)) throw new Error("Use target ports from 1 to 65535.");
      result[key] = parts.map(Number);
    } else {
      result[key] = parts;
    }
  }
  return result;
}

function updateRuleForm() {
  const action = $("rule-action").value;
  $("rule-egress-field").hidden = action !== "egressRef";
  $("rule-egress").required = action === "egressRef";
  $("rule-selector").hidden = !["select", "egressSelector"].includes(action);
  $("rule-require").hidden = !["select", "any"].includes(action);
  $("rule-match").hidden = $("rule-all").checked;
  $("rule-action-note").textContent = t({
    egressRef: "Use an Egress name from this namespace. Transit paths are selected automatically.",
    egressSelector: "Match Egress resources by labels, tags or capabilities. Use Enter to add tags and one line per label.",
    none: "Stop Egress evaluation and continue with ordinary proxy rules.",
    select: "Use a unique proxy tag to restrict this route to a single node. Use Enter to add tags and one line per label.",
    any: "Choose among eligible proxies. Optional required properties restrict the pool.",
    direct: "Connect directly to the destination.",
  }[action]);
}

function previewRule() {
  const action = $("rule-action").value;
  try {
    const match = $("rule-all").checked ? null : readFields("match", matchFields, editing.current?.spec.match);
    const conditions = match ? Object.entries(match).map(([key, values]) =>
      t(matchFields[key]?.[0] || key) + " " + values.join(t(" or "))).join(t(" and ")) : t("All traffic");
    const target = [t(actions[editing.kind][action])];
    if (action === "egressRef") target.push(egressLabel($("rule-egress").value.trim(), $("rule-namespace").value.trim()));
    if (["select", "egressSelector"].includes(action)) target.push(summaryFields(readFields("selector", selectorFields), selectorFields));
    if (["select", "any"].includes(action)) target.push(summaryFields(readFields("require", selectorFields), selectorFields));
    $("rule-summary").textContent = (conditions || t("Add condition")) + " → " + target.filter(Boolean).join(" · ");
  } catch (error) {
    $("rule-summary").textContent = t(error.message);
  }
}

async function suggestProxyTags(editor) {
  if (!canRead("nodes")) return;
  try {
    const {items} = await readTable("nodes");
    if (editing !== editor) return;
    const options = new Map();
    for (const node of items) {
      for (const tag of node.admin?.tags || []) {
        if (!options.has(tag)) options.set(tag, []);
        options.get(tag).push(resourceName(node));
      }
    }
    for (const [tag, names] of options) $("proxy-tags").append(new Option(names.join(", "), tag));
  } catch {
    // Suggestions are optional. Manual tags remain available without node access.
  }
}

function finishRule() {
  editing = undefined;
  $("rule-dialog").close();
  updateRulesControls();
}

function openRule(kind, current) {
  if (!discardRule()) return;
  const spec = current?.spec || {};
  const metadata = current?.metadata || {};
  const orders = routing.rules.map((r) => r.spec.order).filter(Number.isInteger);
  editing = { current, kind, changed: false };
  $("rule-title").textContent = t(`${current ? "Edit" : "New"} ${kind === "EgressRule" ? "Egress" : "proxy"} rule`);
  const prefix = kind === "EgressRule" ? "egress" : "proxy";
  const names = new Set(routing.rules.flatMap(rule => [rule.metadata.name,displayName(rule.metadata)]));
  let number = 1;
  while (names.has(prefix + "-" + number)) number++;
  editing.id = metadata.name || prefix + "-" + number;
  $("rule-name").value = displayName(metadata) || editing.id;
  $("rule-id").textContent = editing.id;
  $("rule-namespace").readOnly = !!current;
  $("rule-advanced").open = false;
  $("proxy-tags").replaceChildren();
  for (const el of document.querySelectorAll("#rule-selector .tokens input, #rule-required .tokens input")) {
    if (kind === "ProxyRule") el.setAttribute("list", "proxy-tags");
    else el.removeAttribute("list");
  }
  if (kind === "ProxyRule") suggestProxyTags(editing);
  $("rule-namespace").value = metadata.namespace || "";
  let nextOrder = Math.max(0, ...orders) + 10;
  if (nextOrder > 4294967295) {
    const taken = new Set(orders);
    nextOrder = 0;
    while (taken.has(nextOrder)) nextOrder++;
  }
  $("rule-order").value = spec.order ?? nextOrder;
  $("rule-action").replaceChildren(...Object.entries(actions[kind]).map(([value, label]) => new Option(t(label), value)));
  if (current) $("rule-action").value = ruleAction(spec, kind);
  $("rule-egress").value = spec.egressRef || "";
  const egresses = $("rule-egresses");
  const suggest = () => {
    const namespace = $("rule-namespace").value.trim() || "default";
    const names = (routing.egresses || []).filter((id) =>
      qualifiedId(id.split("/").pop(), namespace) === id);
    egresses.replaceChildren(...names.map(id => {
      const name = id.split("/").pop();
      return new Option(egressLabel(name,namespace),name);
    }));
  };
  $("rule-namespace").oninput = suggest;
  suggest();
  $("rule-all").checked = !!current && !spec.match;
  showFields("match", matchFields, spec.match);
  showFields("selector", selectorFields, kind === "EgressRule" ? spec.egressSelector : spec.select);
  showFields("require", selectorFields, spec.require);
  $("rule-require").open = !!spec.require;
  $("rule-error").textContent = "";
  updateRuleForm();
  previewRule();
  updateRulesControls();
  const panel = $("rule-dialog");
  if (!panel.open) {
    if (matchMedia("(min-width: 1024px)").matches) panel.show();
    else panel.showModal();
  }
  panel.scrollTop = 0;
  $(spec.catchAll ? "rule-all" : "condition-options").focus({preventScroll:true});
  if (!panel.matches(":modal")) panel.scrollIntoView({block:"end"});
}

function applyRule(event) {
  event.preventDefault();
  try {
    const { current, kind } = editing;
    const display = $("rule-name").value.trim();
    const metadata = { ...current?.metadata, name: editing.id };
    const namespace = $("rule-namespace").value.trim();
    if (namespace) metadata.namespace = namespace; else delete metadata.namespace;
    const spec = { ...current?.spec, order: $("rule-order").valueAsNumber };
    if (!validDisplay(display)) throw new Error("Invalid display name");
    const peers = routing.rules.filter(row => row !== current && row.kind === kind &&
      (row.metadata.namespace || "default") === (namespace || "default"));
    if (peers.some(row => displayName(row.metadata) === display)) throw new Error("Duplicate display name");
    if (display !== metadata.name || metadata.annotations) metadata.annotations = {[displayKey]: display};
    if (routing.rules.some((item) => item !== current && item.spec.order === spec.order)) {
      throw new Error("Use a unique order across all Egress and proxy rules.");
    }
    if ($("rule-all").checked) {
      delete spec.match;
      spec.catchAll = true;
    } else {
      delete spec.catchAll;
      spec.match = readFields("match", matchFields, spec.match);
      if (!Object.keys(spec.match).length) throw new Error("Add a condition or choose Match all traffic.");
    }
    for (const key of ["egressRef", "egressSelector", "mode", "select", "proxy", "require"]) delete spec[key];
    const action = $("rule-action").value;
    if (action === "egressRef") {
      spec.egressRef = $("rule-egress").value.trim();
      if (!spec.egressRef) throw new Error("An Egress name is required.");
    } else if (action === "none") spec.mode = "none";
    else if (action === "direct") spec.proxy = "direct";
    else if (action === "any") spec.select = "any";
    else {
      const previous = current?.spec[action];
      spec[action] = readFields("selector", selectorFields, typeof previous === "object" ? previous : null);
      if (!Object.keys(spec[action]).length) throw new Error("Provide at least one selector property.");
    }
    if (action === "select" || action === "any") {
      const required = readFields("require", selectorFields, current?.spec.require);
      if (Object.keys(required).length) spec.require = required;
    }
    const row = { apiVersion: "pathchord.io/v1", ...current, kind, metadata, spec };
    if (current) routing.rules[routing.rules.indexOf(current)] = row;
    else routing.rules.push(row);
    finishRule();
    $("rule-search").value = "";
    changedRules();
  } catch (error) {
    if (["Invalid display name","Duplicate display name"].includes(error.message) || routing.rules.some(item => item !== editing.current && item.spec.order === $("rule-order").valueAsNumber)) $("rule-advanced").open = true;
    $("rule-error").textContent = t(error.message);
    if ($("rule-advanced").open) $("rule-advanced").scrollIntoView({ block: "center" });
  }
}

buildFields($("rule-common"), "match", matchFields);
for (const [id, prefix] of [["rule-selector", "selector"], ["rule-required", "require"]]) {
  $(id).className = "rule-fields";
  buildFields($(id), prefix, selectorFields);
}
$("rule-form").addEventListener("invalid", event => {
  if (event.target.closest("#rule-advanced")) $("rule-advanced").open = true;
}, true);
$("condition-options").onchange = event => {
  const option = event.target.selectedOptions[0];
  event.target.value = "";
  option.activate?.();
};
$("rule-action").onchange = updateRuleForm;
$("rule-all").onchange = updateRuleForm;
$("rule-form").oninput = () => {
  if (!editing) return;
  editing.changed = true;
  previewRule();
  $("rule-error").textContent = "";
};
$("rule-form").onsubmit = applyRule;
function discardRule() {
  return !editing?.changed || confirm(t("Discard this rule edit?"));
}
$("rule-close").onclick = $("rule-cancel").onclick = () => {
  if (discardRule()) finishRule();
};
$("rule-dialog").oncancel = (event) => {
  event.preventDefault();
  if (discardRule()) finishRule();
};
$("rule-dialog").onkeydown = event => {
  if (event.key === "Escape" && !$("rule-dialog").matches(":modal")) {
    event.preventDefault();
    if (discardRule()) finishRule();
  }
};
$("add-egress-rule").onclick = () => openRule("EgressRule");
$("add-proxy-rule").onclick = () => openRule("ProxyRule");
$("fallback-name").onchange = () => {
  const fallback = routing.rules.find(rule => rule.kind === "FallbackPolicy");
  if (!fallback) return;
  const name = $("fallback-name").value.trim();
  if (!validDisplay(name)) {
    $("fallback-name").value = displayName(fallback.metadata);
    return rulesMessage("Invalid display name","bad");
  }
  fallback.metadata.annotations = {[displayKey]: name};
  changedRules();
};
$("rules-fallback").onchange = (event) => {
  const fallback = routing.rules.find((rule) => rule.kind === "FallbackPolicy");
  if (fallback) fallback.spec.action = event.target.value;
  else routing.rules.push({ apiVersion: "pathchord.io/v1", kind: "FallbackPolicy", metadata: { name: "fallback" }, spec: { action: event.target.value } });
  changedRules();
};
$("rules-source").oninput = changedRules;
$("rules-reload").onclick = () => rulesRequest("load");
$("rules-validate").onclick = () => rulesRequest("preview");
$("rules-save").onclick = () => rulesRequest("save");
$("rules-visual").onclick = () => switchRules("visual");
$("rules-yaml").onclick = () => switchRules("yaml");
window.addEventListener("beforeunload", (event) => {
  if (routing.dirty || editing?.changed) {
    event.preventDefault();
    event.returnValue = true;
  }
});

for (const tab of document.querySelectorAll(".tab")) tab.onclick = () => {
  selectView(tab.dataset.view);
  loadSnapshots();
  const title = document.querySelector(".view.active h1");
  title.tabIndex = -1;
  title.focus();
};
$("menu").onclick = () => {
  const open = $("tabs").classList.toggle("expanded");
  $("menu").setAttribute("aria-expanded",String(open));
  if (open) $("tabs").querySelector(".tab.active").focus();
};
$("tabs").onkeydown = event => {
  if (event.key === "Escape") {
    $("tabs").classList.remove("expanded");
    $("menu").setAttribute("aria-expanded","false");
    $("menu").focus();
  }
};
$("refresh").onclick = refreshAll;
$("authenticate").onclick = () => {
  tokenInput.value = credential;
  $("auth-dialog").showModal();
};
$("auth-cancel").onclick = () => $("auth-dialog").close();
$("auth-form").onsubmit = event => {
  event.preventDefault();
  if ((routing.dirty || editing?.changed) && !confirm(t("Changing credentials will discard the rule draft. Continue?"))) return;
  credential = tokenInput.value.trim();
  sessionStorage.setItem("pathchord-token",credential);
  clearContext();
  refreshAll();
};

function handleEvent(event) {
  if (event.id) {
    state.lastEventId = event.id;

  }
  if (event.data) {
    try {
      const parsed = JSON.parse(event.data);
      if (parsed.type && parsed.type !== "metrics.snapshot") {
        state.events.push(parsed);
        if (state.events.length > 100) state.events.shift();
        renderEvents();
      }
      scheduleRefresh();
    } catch { /* keep the stream alive after an invalid optional event */ }
  }
}


async function connectEvents() {
  const active = new AbortController();
  stream = active;
  const started = Date.now();
  try {
    const headers = { Accept: "text/event-stream", ...authHeaders() };
    if (state.lastEventId) headers["Last-Event-ID"] = state.lastEventId;
    const response = await fetch("/api/v1/events", { headers, signal: active.signal, cache:"no-store" });
    if (stream !== active) return;
    if ([401,403].includes(response.status)) return accessLost();
    if (!response.ok || !response.body) throw new Error(`Event stream HTTP ${response.status}`);
    $("stream-health").textContent = t("Live events");
    $("stream-health").classList.remove("failed");
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let event = {};
    while (true) {
      const { value, done } = await reader.read();
      if (done || stream !== active) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop();
      for (const raw of lines) {
        const line = raw.replace(/\r$/, "");
        if (!line) { handleEvent(event); event = {}; continue; }
        if (line.startsWith("id:")) event.id = line.slice(3).trim();
        else if (line.startsWith("event:")) event.type = line.slice(6).trim();
        else if (line.startsWith("data:")) event.data = `${event.data || ""}${line.slice(5).trim()}`;
      }
    }
  } catch { /* A stream error and a clean EOF both require resynchronization. */ }
  if (stream !== active) return;
  stream = null;
  $("stream-health").textContent = t("Live updates interrupted. Reconnecting…");
  $("stream-health").classList.add("failed");
  for (const key of observed.keys()) markStale(key,t("Live updates interrupted"));
  if (Date.now()-started > 30000) backoff = 1000;
  reconnect = setTimeout(() => {
    reconnect = null;
    refreshAll();
  },backoff);
  backoff = Math.min(backoff * 2,30000);
}

for (const name of ["sessions","nodes","connections","paths","listeners","subscriptions","devices","egresses","proxy"]) {
  const el = document.createElement("div");
  el.className = "freshness";
  el.id = name + "-health";
  $("view-" + name).querySelector(".section-head").after(el);
}
bindDevices();
localize();
renderEvents();
refreshAll();
setInterval(() => { if (!document.hidden && grants) refreshAll(); },15000);
document.addEventListener("visibilitychange", () => { if (!document.hidden) refreshAll(); });
