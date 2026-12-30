"use strict";
const el = (id) => document.getElementById(id);
let token = "",
  namespace = "",
  lifetime = 0;
const cursors = new Map();

async function request(path, method = "GET", payload) {
  const headers = { Authorization: "Bearer " + token };
  if (payload) {
    headers["Content-Type"] = "application/json";
    headers["Idempotency-Key"] = crypto.randomUUID();
  }
  const response = await fetch("/api/v1/" + path, {
    method,
    headers,
    redirect: "error",
    credentials: "omit",
    cache: "no-store",
    body: payload && JSON.stringify(payload),
  });
  if (!response.ok) throw new Error("Request failed (" + response.status + ")");
  return response.json();
}
function row(container, parts) {
  const entry = document.createElement("div");
  entry.className = "entry";
  for (const value of parts) {
    const span = document.createElement("span");
    span.textContent = value;
    entry.append(span);
  }
  el(container).append(entry);
}
async function load(kind, reset = false) {
  const generation = lifetime;
  const cursor = reset ? null : cursors.get(kind);
  const isDevices = kind === "tokens";
  const target = isDevices ? "devices" : "entries";
  const button = el(isDevices ? "moreDevices" : "more");
  button.disabled = true;
  try {
    const data = await request(
      "namespaces/" +
        namespace +
        "/" +
        kind +
        (cursor ? "?cursor=" + encodeURIComponent(cursor) : ""),
    );
    if (generation !== lifetime) return;
    if (reset) el(target).replaceChildren();
    for (const item of data.items) {
      if (isDevices)
        row(target, [
          item.grant.name,
          item.tokenId,
          item.grant.permission +
            " · " +
            item.state +
            (item.emptyScope ? " · no resources" : ""),
        ]);
      else
        row(target, [
          item.change.kind,
          item.change.metadata.namespace + "/" + item.change.metadata.name,
          "r" + item.revision + " · " + item.change.operation,
        ]);
    }
    cursors.set(kind, data.nextCursor);
    button.hidden = !data.nextCursor;
    if (isDevices) el("admin").hidden = false;
    else el("empty").hidden = el(target).childElementCount > 0;
  } catch (error) {
    if (generation !== lifetime) return;
    el(target).replaceChildren();
    button.hidden = true;
    if (isDevices) el("admin").hidden = true;
    if (!isDevices || error.message !== "Request failed (403)")
      el("notice").textContent = error.message;
  } finally {
    button.disabled = false;
  }
}
async function refresh() {
  const generation = ++lifetime;
  el("notice").textContent = "";
  el("entries").replaceChildren();
  el("devices").replaceChildren();
  el("admin").hidden = true;
  el("more").hidden = true;
  const info = await request("namespaces/" + namespace);
  if (generation !== lifetime) return;
  el("name").textContent = info.name;
  el("ns").textContent = info.namespaceId;
  el("epoch").textContent = info.epoch;
  el("mode").textContent = info.frozen ? "Frozen" : info.mode;
  el("welcome").hidden = true;
  el("workspace").hidden = false;
  el("logout").hidden = false;
  await Promise.all([load("changes", true), load("tokens", true)]);
}
el("action").onchange = () => {
  const create = el("action").value === "create";
  el("target").textContent = create ? "Namespace name" : "Namespace UUID";
  el("credential").textContent = create
    ? "Instance Root Token"
    : "Namespace Token";
  el("submit").textContent = create ? "Create Namespace" : "Connect";
  el("identity").value = el("token").value = "";
};
el("connect").onsubmit = async (event) => {
  event.preventDefault();
  const create = el("action").value === "create";
  const identity = el("identity").value.trim();
  if (
    !create &&
    !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(identity)
  ) {
    el("notice").textContent = "Enter a valid Namespace UUID.";
    return;
  }
  el("submit").disabled = true;
  token = el("token").value.trim();
  el("token").value = "";
  try {
    namespace = identity;
    if (create) {
      const data = await request("namespaces", "POST", { name: identity });
      token = data.admin.token;
      namespace = data.namespace.namespaceId;
      el("ns").textContent = namespace;
      el("once").value = token;
      el("issued").hidden = false;
      el("workspace").hidden = el("logout").hidden = false;
      el("welcome").hidden = true;
    }
    await refresh();
  } catch (error) {
    if (el("workspace").hidden) token = "";
    el("notice").textContent = error.message;
  } finally {
    el("submit").disabled = false;
  }
};
el("more").onclick = () => load("changes");
el("moreDevices").onclick = () => load("tokens");
el("copy").onclick = async () => {
  try {
    await navigator.clipboard.writeText(el("once").value);
    el("copy").textContent = "Copied";
  } catch {
    el("once").type = "text";
    el("once").select();
  }
};
el("dismiss").onclick = () => {
  el("once").value = "";
  el("issued").hidden = true;
};
el("refresh").onclick = () =>
  refresh().catch((error) => {
    el("notice").textContent = error.message;
  });
el("logout").onclick = () => location.reload();
window.addEventListener("pagehide", () => {
  lifetime++;
  token = "";
  el("once").value = "";
  el("token").value = "";
});
window.addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});
