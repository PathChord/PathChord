const state = {
  generation: 0,
  sequence: 0,
  listeners: [],
  events: [],
  lastEventId: sessionStorage.getItem("pathchord-last-event-id") || "",
  refreshTimer: null,
};

const $ = (id) => document.getElementById(id);
const tokenInput = $("token");
tokenInput.value = sessionStorage.getItem("pathchord-token") || "";

function authHeaders() {
  const token = tokenInput.value.trim();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function requestId() {
  return crypto.randomUUID ? crypto.randomUUID().replaceAll("-", "") : `${Date.now()}${Math.random()}`.replace(".", "");
}

function showNotice(message, type = "") {
  const notice = $("notice");
  notice.textContent = message;
  notice.className = `notice ${type}`.trim();
  notice.hidden = false;
  clearTimeout(showNotice.timer);
  showNotice.timer = setTimeout(() => { notice.hidden = true; }, 5000);
}

async function api(path, options = {}, includeEnvelope = false) {
  const headers = {
    Accept: "application/json",
    ...authHeaders(),
    ...(options.headers || {}),
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    headers["X-Request-ID"] = requestId();
    headers["X-PathChord-Generation"] ??= String(state.generation);
  }
  const response = await fetch(path, { ...options, headers });
  let envelope;
  try { envelope = await response.json(); } catch { throw new Error(`HTTP ${response.status}`); }
  if (!response.ok || envelope.ok === false) {
    const error = envelope.error || {};
    throw Object.assign(new Error(error.message || error.code || `HTTP ${response.status}`), { status: response.status, reason: error.details?.reason });
  }
  const applied = envelope.result?.applied_generation?.value;
  if (Number.isInteger(applied)) state.generation = applied;
  return includeEnvelope ? envelope : (envelope.result ?? envelope);
}

function text(value, fallback = "-") {
  return value === null || value === undefined || value === "" ? fallback : String(value);
}

function resourceName(item) {
  if (!item.name) return item.id;
  return item.namespace && item.namespace !== "default" ? `${item.namespace}/${item.name}` : item.name;
}

function tags(values, tone = "") {
  const fragment = document.createDocumentFragment();
  const list = Array.isArray(values) ? values : Object.entries(values || {}).map(([key, value]) => `${key}=${value}`);
  if (!list.length) {
    const span = document.createElement("span");
    span.className = "muted";
    span.textContent = "None";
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
  $(`${prefix}-state`).textContent = text(value, "Unknown");
  $(`${prefix}-dot`).className = `dot ${stateClass(value) || "neutral"}`;
}

function emptyRow(body, columns, label = "No resources") {
  body.replaceChildren();
  const row = body.insertRow();
  const cell = row.insertCell();
  cell.colSpan = columns;
  cell.className = "empty";
  cell.textContent = label;
}

function cell(row, content, className = "") {
  const value = row.insertCell();
  if (content instanceof Node) value.append(content); else value.textContent = text(content);
  if (className) value.className = className;
  return value;
}

function renderStatus(status) {
  setStatus("control", status.control_plane?.state);
  setStatus("runtime", status.runtime_snapshot?.state);
  setStatus("path", status.data_path_summary);
  state.generation = Number(status.configuration_generation || 0);
  $("metric-sessions").textContent = status.sessions ?? 0;
  $("metric-paths").textContent = status.ready_paths ?? 0;
  $("metric-streams").textContent = status.streams ?? 0;
  $("metric-targets").textContent = status.target_connections ?? 0;
  $("snapshot-time").textContent = `Configuration generation ${state.generation}; observation generation ${status.observation_generation ?? 0}`;
}

function renderNodes(result) {
  const body = $("nodes-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 6, "No nodes");
  body.replaceChildren();
  items.forEach((item) => {
    const row = body.insertRow();
    cell(row, resourceName(item), "mono");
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
    button.textContent = "Edit";
    button.dataset.node = item.id;
    button.addEventListener("click", () => openNodeDialog(item));
    actions.append(button);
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
    cell(row, item.egress_id);
    cell(row, item.state, `state ${stateClass(item.state)}`);
    cell(row, item.ready_path_count);
    cell(row, item.admission_generation, "mono");
  });
}

function renderConnections(result) {
  const body = $("connections-body");
  const items = result.items || [];
  if (!items.length) return emptyRow(body, 5, "No live connections");
  body.replaceChildren();
  items.forEach((item) => {
    const row = body.insertRow();
    cell(row, item.connection_id, "mono");
    cell(row, `${text(item.session_id)} / ${text(item.stream_id)}`, "mono");
    cell(row, item.state, `state ${stateClass(item.state)}`);
    cell(row, item.target ?? item.target_redaction_reason ?? "Redacted", item.target ? "" : "muted");
    cell(row, `${item.bytes_sent || 0} up / ${item.bytes_received || 0} down`, "mono");
  });
}

function renderListeners(result) {
  const body = $("listeners-body");
  const items = result.items || [];
  state.listeners = items;
  if (!items.length) emptyRow(body, 5, "No listeners"); else {
    body.replaceChildren();
    items.forEach((item) => {
      const row = body.insertRow();
      cell(row, resourceName(item), "mono");
      cell(row, item.kind);
      cell(row, item.bind, "mono");
      cell(row, item.state, `state ${stateClass(item.state)}`);
      cell(row, tags(item.allowed_sources || []));
    });
  }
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
    cell(row, resourceName(item), "mono");
    cell(row, item.source_type);
    cell(row, item.source?.user_agent || "clash.meta", "mono");
    cell(row, item.state, `state ${stateClass(item.state)}`);
    cell(row, item.revision, "mono");
    cell(row, item.last_error, item.last_error ? "state bad" : "muted");
    const actions = document.createElement("div");
    actions.className = "row-actions";
    const refresh = document.createElement("button");
    refresh.className = "button secondary small";
    refresh.type = "button";
    refresh.textContent = "Refresh";
    refresh.addEventListener("click", () => mutateSubscription(item.id, "refresh", item.revision));
    const remove = document.createElement("button");
    remove.className = "button danger small";
    remove.type = "button";
    remove.textContent = "Delete";
    remove.addEventListener("click", () => mutateSubscription(item.id, "delete"));
    actions.append(refresh, remove);
    cell(row, actions);
  });
}

function renderProxy(result) {
  $("proxy-enabled").textContent = result.enabled ? "Enabled" : "Disabled";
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

async function refreshAll(silent = false) {
  const sequence = ++state.sequence;
  try {
    const status = await api("/api/v1/status");
    if (sequence !== state.sequence) return;
    const egress = Number.isSafeInteger(status.authorization_generation);
    showGatewayRole(egress);
    if (egress) {
      await refreshDevices(status, sequence);
      return;
    }
    const [nodes, sessions, connections, listeners, subscriptions, metrics, proxy] = await Promise.all([
      api("/api/v1/nodes"), api("/api/v1/sessions"),
      api("/api/v1/connections"), api("/api/v1/listeners"), api("/api/v1/subscriptions"),
      api("/api/v1/metrics/snapshot"), api("/api/v1/system-proxy"),
    ]);
    if (sequence !== state.sequence) return;
    renderStatus(status); renderNodes(nodes); renderSessions(sessions); renderConnections(connections);
    renderListeners(listeners); renderSubscriptions(subscriptions); renderProxy(proxy);
    if (metrics.captured_at_ms) $("snapshot-time").textContent += `; captured ${new Date(metrics.captured_at_ms).toLocaleTimeString()}`;
    if (!silent) showNotice("Snapshot refreshed", "success");
  } catch (error) {
    if (sequence !== state.sequence) return;
    if (devices || !document.querySelector('[data-view="devices"]').hidden) {
      resetDevices();
      $("device-summary").textContent = error.message;
    }
    showNotice(error.message, "error");
  }
}

function scheduleRefresh() {
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => refreshAll(true), 250);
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
    await api("/api/v1/subscriptions", {
      method: "POST",
      body: JSON.stringify({
        id: $("subscription-id").value.trim(),
        display_name: $("subscription-name").value.trim(),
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
    showNotice("System proxy enabled", "success"); await refreshAll(true);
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
  $("rules-status").textContent = message;
  $("rules-status").className = `state ${type}`;
}

function updateRulesControls() {
  const { busy, revision, dirty, mode, editable } = routing;
  const ready = !busy && !!revision;
  $("rules-reload").disabled = !!busy;
  $("rules-save").disabled = !ready || !editable || !dirty || routing.conflict;
  $("rules-validate").disabled = !ready;
  $("rules-state").textContent = !revision ? "Not loaded" : !editable ? "Read only" : dirty ? "Unsaved changes" : "Saved";
  $("rules-state").className = dirty ? "state warn" : "state";
  for (const name of ["visual", "yaml"]) {
    $(`rules-${name}`).disabled = !ready;
    $(`rules-${name}`).setAttribute("aria-pressed", String(mode === name));
    $(`rules-${name}-pane`).hidden = !revision || mode !== name;
  }
  $("rules-source").readOnly = !ready || !editable;
  $("rules-visual-pane").querySelectorAll("button, select").forEach((field) => {
    field.disabled = !ready || !editable;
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
    return `${fields[key]?.[0] || key} · ${entries.join(", ")}`;
  }).join(" / ");
}

function renderRules() {
  for (const [kind, id] of [["EgressRule", "egress-rules"], ["ProxyRule", "proxy-rules"]]) {
    const list = $(id);
    list.replaceChildren();
    const rows = routing.rules.filter((rule) => rule.kind === kind).sort((a, b) => a.spec.order - b.spec.order);
    if (!rows.length) list.append(ruleText("p", "empty", kind === "EgressRule" ? "No Egress rules" : "No ordinary proxy rules"));
    rows.forEach((rule, i) => {
      const { metadata, spec } = rule;
      const action = ruleAction(spec, kind);
      const row = ruleText("div", "rule-row");
      const name = resourceName(metadata);
      const conditions = ruleText("div", "rule-conditions");
      conditions.append(ruleText("strong", "", name), ruleText("p", "", summaryFields(spec.match, matchFields) || "All traffic"));
      const target = ruleText("div", "rule-target");
      const destination = spec.egressRef || actions[kind][action];
      target.append(ruleText("strong", "", destination));
      if (action === "select" || action === "egressSelector") target.append(ruleText("p", "", summaryFields(spec[action], selectorFields)));
      if (spec.require) target.append(ruleText("p", "", summaryFields(spec.require, selectorFields)));
      row.append(ruleText("span", "rule-order mono", spec.order), conditions, target);
      if (routing.editable) {
        const buttons = ruleText("div", "row-actions");
        function button(label, title, handler) {
          const b = ruleText("button", `button small ${label === "Delete" ? "danger" : "secondary"}`, label);
          b.type = "button";
          b.title = title;
          b.setAttribute("aria-label", `${title} ${name}`);
          b.addEventListener("click", handler);
          buttons.append(b);
        }
        function move(sibling) {
          [spec.order, sibling.spec.order] = [sibling.spec.order, spec.order];
          changedRules();
        }
        if (i) button("↑", "Move up", () => move(rows[i - 1]));
        if (i + 1 < rows.length) button("↓", "Move down", () => move(rows[i + 1]));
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
}

function ruleText(type, className, value = "") {
  const el = document.createElement(type);
  el.className = className;
  el.textContent = value;
  return el;
}

async function rulesRequest(operation, switchTo) {
  const draft = routing;
  if (draft.busy) return;
  const read = operation === "load";
  const save = operation === "save";
  if (read && draft.dirty && !confirm("Discard unsaved rule changes and reload from the service?")) return;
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

function buildFields(container, prefix, fields) {
  for (const [key, [title, hint]] of Object.entries(fields)) {
    const label = ruleText("label", "", title);
    const input = document.createElement("textarea");
    input.rows = 2;
    input.id = `rule-${prefix}-${key}`;
    input.placeholder = hint;
    input.spellcheck = false;
    label.append(input);
    container.append(label);
  }
}

function showFields(prefix, fields, values) {
  for (const key of Object.keys(fields)) {
    const input = $(`rule-${prefix}-${key}`);
    const items = values?.[key] || [];
    input.defaultValue = key === "labels"
      ? Object.entries(items).map(([k, v]) => `${k}=${v}`).join("\n")
      : items.join("\n");
    input.value = input.defaultValue;
  }
}

// Modify only changed keys, keeping fields that the form does not model intact.
function readFields(prefix, fields, previous) {
  const result = { ...previous };
  for (const [key, [title]] of Object.entries(fields)) {
    const input = $(`rule-${prefix}-${key}`);
    if (input.value === input.defaultValue) continue;
    const parts = input.value.split(key === "targetPorts" ? /[,\n]/ : "\n").map((v) => v.trim()).filter(Boolean);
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
      if (["protocols", "capabilities"].includes(key) && parts.some((v) => !["tcp", "udp"].includes(v))) {
        throw new Error(`${title} support tcp and udp. Enter one per line.`);
      }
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
  $("rule-action-note").textContent = {
    egressRef: "Use an Egress name from this namespace. Transit paths are selected automatically.",
    egressSelector: "Match Egress resources by labels, tags or capabilities. Enter one value per line.",
    none: "Stop Egress evaluation and continue with ordinary proxy rules.",
    select: "Use a unique proxy tag to restrict this route to a single node. Enter one value per line.",
    any: "Choose among eligible proxies. Optional required properties restrict the pool.",
    direct: "Connect directly to the destination.",
  }[action];
}

function openRule(kind, current) {
  const spec = current?.spec || {};
  const metadata = current?.metadata || {};
  const orders = routing.rules.map((r) => r.spec.order).filter(Number.isInteger);
  editing = { current, kind, changed: false };
  $("rule-title").textContent = `${current ? "Edit" : "New"} ${kind === "EgressRule" ? "Egress" : "proxy"} rule`;
  $("rule-name").value = metadata.name || "";
  $("rule-namespace").value = metadata.namespace || "";
  $("rule-order").value = spec.order ?? Math.max(0, ...orders) + 10;
  $("rule-action").replaceChildren(...Object.entries(actions[kind]).map(([value, label]) => new Option(label, value)));
  if (current) $("rule-action").value = ruleAction(spec, kind);
  $("rule-egress").value = spec.egressRef || "";
  const egresses = $("rule-egresses");
  const suggest = () => {
    const namespace = $("rule-namespace").value.trim() || "default";
    const names = (routing.egresses || []).filter((id) =>
      id.includes("/") ? id.startsWith(namespace + "/") : namespace === "default");
    egresses.replaceChildren(...names.map((id) => new Option(id.split("/").pop())));
  };
  $("rule-namespace").oninput = suggest;
  suggest();
  $("rule-all").checked = !!current && !spec.match;
  showFields("match", matchFields, spec.match);
  showFields("selector", selectorFields, kind === "EgressRule" ? spec.egressSelector : spec.select);
  showFields("require", selectorFields, spec.require);
  $("rule-advanced").open = Object.keys(spec.match || {}).some((key) => Object.hasOwn(extraMatchFields, key));
  $("rule-require").open = !!spec.require;
  $("rule-error").textContent = "";
  updateRuleForm();
  $("rule-dialog").showModal();
}

function applyRule(event) {
  event.preventDefault();
  try {
    const { current, kind } = editing;
    const metadata = { ...current?.metadata, name: $("rule-name").value.trim() };
    const namespace = $("rule-namespace").value.trim();
    if (namespace) metadata.namespace = namespace; else delete metadata.namespace;
    const spec = { ...current?.spec, order: $("rule-order").valueAsNumber };
    if (!metadata.name) throw new Error("A rule name is required.");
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
    $("rule-dialog").close();
    changedRules();
  } catch (error) {
    $("rule-error").textContent = error.message;
  }
}

const extraMatchFields = Object.fromEntries(Object.entries(matchFields).slice(4));
buildFields($("rule-common"), "match", Object.fromEntries(Object.entries(matchFields).slice(0, 4)));
buildFields($("rule-extra"), "match", extraMatchFields);
for (const [id, prefix] of [["rule-selector", "selector"], ["rule-required", "require"]]) {
  $(id).className = "rule-fields";
  buildFields($(id), prefix, selectorFields);
}
$("rule-action").onchange = updateRuleForm;
$("rule-all").onchange = updateRuleForm;
$("rule-form").oninput = () => { editing.changed = true; };
$("rule-form").onsubmit = applyRule;
function discardRule() {
  return !editing?.changed || confirm("Discard this rule edit?");
}
$("rule-close").onclick = $("rule-cancel").onclick = () => {
  if (discardRule()) $("rule-dialog").close();
};
$("rule-dialog").oncancel = (event) => {
  if (!discardRule()) event.preventDefault();
};
$("rule-dialog").onclose = () => { editing = undefined; };
$("add-egress-rule").onclick = () => openRule("EgressRule");
$("add-proxy-rule").onclick = () => openRule("ProxyRule");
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

document.querySelectorAll(".tab").forEach((tab) => tab.addEventListener("click", () => {
  document.querySelectorAll(".tab").forEach((candidate) => candidate.classList.toggle("active", candidate === tab));
  if (tab.dataset.view === "rules" && !routing.revision) rulesRequest("load");
  document.querySelectorAll(".view").forEach((view) => view.classList.toggle("active", view.id === `view-${tab.dataset.view}`));
}));

$("refresh").addEventListener("click", () => refreshAll());
tokenInput.addEventListener("change", () => {
  if (routing.dirty && !confirm("Changing credentials will discard the rule draft. Continue?")) {
    tokenInput.value = sessionStorage.getItem("pathchord-token") || "";
    return;
  }
  resetDevices();
  routing = {};
  $("rules-source").value = "";
  $("egress-rules").replaceChildren();
  $("proxy-rules").replaceChildren();
  rulesMessage("");
  updateRulesControls();
  if ($("view-rules").classList.contains("active")) rulesRequest("load");
  sessionStorage.setItem("pathchord-token", tokenInput.value.trim());
  refreshAll();
  connectEvents();
});

function handleEvent(event) {
  if (event.id) {
    state.lastEventId = event.id;
    sessionStorage.setItem("pathchord-last-event-id", event.id);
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

let eventAbort;
async function connectEvents() {
  if (eventAbort) eventAbort.abort();
  eventAbort = new AbortController();
  try {
    const headers = { Accept: "text/event-stream", ...authHeaders() };
    if (state.lastEventId) headers["Last-Event-ID"] = state.lastEventId;
    const response = await fetch("/api/v1/events", { headers, signal: eventAbort.signal });
    if (!response.ok || !response.body) throw new Error(`Event stream HTTP ${response.status}`);
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let event = {};
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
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
  } catch (error) {
    if (error.name !== "AbortError") setTimeout(connectEvents, 1500);
  }
}

bindDevices();
renderEvents();
refreshAll(true);
connectEvents();
