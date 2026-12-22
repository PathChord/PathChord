// Only Egress advertises the authorization generation. Freeze it with each
// review, independent of refreshes triggered by SSE.
let devices = null;
let review = null;
let card = null;

function resetDevices() {
  devices = review = card = null;
  for (const panel of $("view-devices").querySelectorAll("details.enrollment-help, .enrollment-help details")) panel.open = false;
  $("device-dialog").close();
  $("card-dialog").close();
  $("enrollment-next").hidden = true;
  $("device-list").replaceChildren();
  $("invite-panel").hidden = true;
  $("invite-list").replaceChildren();
  $("device-summary").textContent = $("device-result").textContent = "";
  $("device-add").disabled = $("card-open").disabled = true;
}

async function refreshDevices(status, sequence) {
  const generation = status.authorization_generation;
  const seen = new Set();
  const items = [];
  let token;
  do {
    const page = await api("/api/v1/authorizations?page_size=1000" + (token ? "&page_token=" + encodeURIComponent(token) : ""), {}, true);
    if (sequence !== state.sequence) return;
    if (page.observed_generation?.value !== generation) throw new Error("Authorizations changed. Refresh to review.");
    items.push(...page.result.items);
    token = page.result.next_page_token;
    if (token && (seen.size >= 63 || seen.has(token))) throw new Error(t("Incomplete inventory"));
    seen.add(token);
  } while (token);
  $("device-list").inert = $("invite-list").inert = false;
  devices = {id: status.egress_id, permissions: status.device_permissions || {}, generation, items};
  $("device-add").disabled = !devices.permissions.write;
  $("card-open").disabled = !status.egress_public_key;
  $("enrollment-card").disabled = $("card-open").disabled;
  if ($("enrollment-next").dataset.server !== devices.id) $("enrollment-next").hidden = true;
  $("device-summary").textContent = devices.id + " · " + items.length + (chinese ? " 台已登记设备" : " registered");
  renderDevices();
  const enabled = canRead("invitations") && Boolean(status.pairing_exchange_url);
  $("invite-panel").hidden = !enabled;
  if (enabled) {
    try {
      const result = await api("/api/v1/invitations", {}, true);
      if (sequence !== state.sequence) return;
      if (result.observed_generation?.value !== generation) throw new Error("Refresh to review new requests.");
      renderInvitations(result.result.items, devices);
    } catch (error) {
      if (sequence === state.sequence) $("invite-list").textContent = error.message;
    }
  }
  return status;
}

function renderInvitations(items, snapshot) {
  const list = $("invite-list");
  list.replaceChildren();
  for (const item of items) {
    const row = document.createElement("div");
    row.className = "device-item";
    const details = document.createElement("div");
    details.append(deviceElement("strong", item.id + " · " + item.state),
      deviceElement("p", "Expiry · " + new Date(item.expires_at_ms).toLocaleString()));
    if (item.ingress_id) {
      details.append(deviceElement("p", "Device · " + item.ingress_id),
        deviceElement("p", item.public_key));
    }
    row.append(details);
    list.append(row);
    if (!snapshot.permissions.write) continue;
    const actions = item.state === "pending" ? ["Approve", "Reject"] : item.state === "issued" ? ["Cancel"] : [];
    for (const label of actions) {
      const button = deviceElement("button", label);
      button.className = "button " + (label === "Approve" ? "primary" : "secondary");
      button.onclick = async () => {
        const device = item.ingress_id ? "\nDevice: " + item.ingress_id + "\nFingerprint: " + item.public_key : "";
        const verify = label === "Approve" ? "\nConfirm you independently verified both values. This will grant access." : "";
        if (!confirm(label + " invitation " + item.id + " on " + snapshot.id + "?" + device + verify)) return;
        const body = item.ingress_id ? {ingress_id:item.ingress_id, public_key:item.public_key} : {};
        button.disabled = true;
        try {
          await api("/api/v1/invitations/" + encodeURIComponent(item.id) + "/" + label.toLowerCase(), {
            method: "POST", body: JSON.stringify(body),
            headers: {"X-PathChord-Generation": String(snapshot.generation)},
          });
          showNotice("Invitation updated", "success");
        } catch (error) {
          showNotice(error.message + " Refresh and review the request again.", "error");
        } finally {
          refreshAll(true);
        }
      };
      row.append(button);
    }
  }
  if (!items.length) list.append(deviceElement("p", t("No invitations.")));
}

function deviceElement(tag, value) {
  const element = document.createElement(tag);
  element.textContent = tag === "button" ? t(value) : value;
  return element;
}

function renderDevices() {
  const list = $("device-list");
  list.replaceChildren();
  if (!devices) return;
  const term = $("device-search").value.trim().toLowerCase();
  const filter = $("device-filter").value;
  for (const item of devices.items) {
    const labels = Object.entries(item.administrator_labels || {}).map(([k,v]) => k + "=" + v).join(", ");
    if ((filter && filter !== item.state) || !(item.ingress_id + " " + labels).toLowerCase().includes(term)) continue;
    const row = document.createElement("div");
    row.className = "device-item";
    const name = document.createElement("div");
    name.append(deviceElement("strong", item.ingress_id), deviceElement("p", labels));
    const online = item.active_session_count == null ? "Unknown" : item.active_session_count ? "Online" : "Offline";
    const activity = document.createElement("div");
    activity.append(deviceElement("strong", t(online) + " · " + t(item.state)),
      deviceElement("p", text(item.active_path_count) + " " + t("Paths") + (item.staged_public_key ? " · Rotation pending" : "")));
    const open = deviceElement("button", "Details");
    open.className = "button secondary";
    open.onclick = () => openDevice(item);
    row.append(name, activity, open);
    list.append(row);
  }
  if (!list.childElementCount) list.append(deviceElement("p", t("No matching devices.")));
}

function openDevice(item = null, staging = false) {
  const dialog = $("device-dialog");
  const editing = !item || staging;
  const form = $("device-form");
  form.reset();
  review = {item, staging, generation: devices.generation, id: devices.id};
  $("device-title").textContent = t(staging ? "Stage replacement" : item ? "Device details" : "Add device");
  $("device-owner").textContent = "Egress " + devices.id + " · Authorization generation " + review.generation;
  $("device-import").hidden = !editing;
  $("device-id").readOnly = Boolean(item);
  $("device-id").value = item?.ingress_id || "";
  $("device-key-label").hidden = !editing;
  $("device-key").disabled = $("device-verify").hidden = !editing;
  $("device-verify").querySelector("input").disabled = !editing;
  $("device-error").textContent = "";
  const info = $("device-info");
  const actions = $("device-actions");
  info.replaceChildren();
  actions.replaceChildren();
  function field(label, value) {
    info.append(deviceElement("dt", t(label)), deviceElement("dd", value));
  }
  function key(label, pin, evidence) {
    field(label, pin);
    field("Activity", evidence?.freshness === "fresh" ?
      evidence.active_session_count + " Sessions · " + evidence.active_path_count + " Paths" : "Unknown");
  }
  function action(label, op, tone = "secondary") {
    const button = deviceElement("button", label);
    button.type = op ? "button" : "submit";
    button.className = "button " + tone;
    if (op) button.onclick = () => op === "stage" ? openDevice(item, true) : changeDevice(op);
    actions.append(button);
  }
  if (item) {
    field("Authorization", item.state);
    key("Current", item.public_key, item.primary_activity);
    if (item.staged_public_key) key("Staged", item.staged_public_key, item.staged_activity);
  }
  if (editing) action(staging ? "Stage key" : "Enroll", null, "primary");
  else if (devices.permissions.write) {
    if (item.state === "revoked") {
      if (item.cleanup_complete !== false && item.active_session_count === 0 && item.active_path_count === 0) action("Delete", "delete", "danger");
      else field("Cleanup", t("Waiting for confirmed cleanup before deletion."));
    } else {
      if (devices.permissions.rotation) {
        if (item.staged_public_key) {
          action("Cancel rotation", "cancel-key");
          action("Promote", "promote-key");
        } else action("Stage key", "stage");
      } else field("Rotation", t("Requires bearer-authenticated Web Gateway."));
      if (item.state === "enabled") action("Disable", "disable");
      else action("Enable", "enable");
      action("Revoke", "revoke", "danger");
    }
  }
  if (!dialog.open) dialog.showModal();
}

async function changeDevice(op) {
  const current = review;
  if (!current || current.busy) return;
  const {item, generation, id} = current;
  const ingress = $("device-id").value;
  const impacts = {
    disable: "Suspend access and close all active Sessions.",
    enable: "Allow new authenticated connections.",
    revoke: "Permanently revoke access and close all active Sessions.",
    delete: "Permanently remove this revoked record.",
    "promote-key": "Retire the current fingerprint and close its Sessions.",
    "cancel-key": "Retire the staged fingerprint and close its Sessions.",
  };
  const body = {};
  if (op === "enroll" || op === "stage-key") {
    body.public_key = $("device-key").value;
    body.egress_id = id;
    if (!item) body.ingress_id = ingress;
  } else {
    if (!confirm(ingress + " on " + id + "\n" + t(impacts[op]))) return;
    if (op === "promote-key" || op === "cancel-key") body.staged_public_key = item.staged_public_key;
    if (op === "promote-key" && !(item.staged_activity?.freshness === "fresh" && item.staged_activity.active_session_count > 0)) {
      if (!confirm("No active Session confirmed for " + item.staged_public_key + ". The device may lose access. Promote offline?")) return;
      body.offline_acknowledged = true;
    }
  }
  const suffix = item ? "/" + encodeURIComponent(ingress) + (op === "delete" ? "" : "/" + op) : "";
  current.busy = true;
  try {
    const result = await api("/api/v1/authorizations" + suffix, {
      method: op === "delete" ? "DELETE" : "POST", body: JSON.stringify(body),
      headers: {"X-PathChord-Generation": String(generation)},
    });
    if (current !== review) return;
    $("device-dialog").close();
    $("enrollment-next").hidden = op !== "enroll" || $("card-open").disabled;
    $("enrollment-next").dataset.server = id;
    const cleanup = result.cleanup;
    $("device-result").textContent = ingress + " · " + op + (result.cleanup_complete === false ? " · " + t("Cleanup pending") : " · " + t("Completed")) +
      (cleanup ? " · Closed " + Object.entries(cleanup).map(([k,v]) => v + " " + k.replaceAll("_", " ")).join(", ") : "");
    refreshAll(true);
  } catch (error) {
    if (current !== review) return;
    const hints = {
      already_enrolled: "Already enrolled. Open the existing device.",
      identity_conflict: "ID belongs to another identity. Verify the device or rotate its key.",
      revoked: "Revoked records cannot be re-enabled.",
      offline_acknowledgment_required: "No confirmed replacement Session. Reopen details to review.",
      staged_key_mismatch: "Staged key changed. Refresh and review again.",
    };
    $("device-error").textContent = hints[error.reason] || (error.status === 409 ? "Record changed. Refresh and review again." : error.message);
  } finally { current.busy = false; }
}

async function importRequest() {
  const file = $("device-file").files[0];
  if (!file) return;
  const current = review;
  $("device-verify").querySelector("input").checked = false;
  $("device-key").value = "";
  try {
    let body;
    if (file.type.startsWith("image/")) {
      if (file.size > 5 * 1024 * 1024) throw new Error("Choose a QR image smaller than 5 MiB.");
      if (!window.BarcodeDetector) throw new Error("This browser cannot scan QR images. Choose the request JSON file instead.");
      const image = await createImageBitmap(file);
      try {
        const results = await new BarcodeDetector({formats:["qr_code"]}).detect(image);
        if (results.length !== 1) throw new Error("Choose an image containing exactly one request QR.");
        body = results[0].rawValue;
      } finally { image.close(); }
    } else {
      if (file.size > 16384) throw new Error("Request exceeds 16 KiB.");
      body = await file.arrayBuffer();
    }
    if (review !== current || file !== $("device-file").files[0]) return;
    const request = await api("/api/v1/enrollment/preview", {method: "POST", body});
    if (review !== current || file !== $("device-file").files[0]) return;
    if (current.item && request.ingress_id !== current.item.ingress_id) throw new Error("This request names a different device.");
    $("device-id").value = request.ingress_id;
    $("device-key").value = request.public_key;
    $("device-error").textContent = "";
    $("device-verify").querySelector("input").checked = false;
  } catch (error) {
    if (current === review) $("device-error").textContent = error.message;
  }
}

async function makeCard(event) {
  event.preventDefault();
  const current = card = {};
  $("card-output").hidden = true;
  $("card-error").textContent = "";
  try {
    const endpoints = $("card-addresses").value.trim().split(/\r?\n/).map(line => {
      const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(line.trim());
      if (!match) throw new Error("Use host:port or [IPv6]:port.");
      return {host: match[1] || match[2], port: Number(match[3])};
    });
    const result = await api("/api/v1/enrollment/connection-card", {method: "POST", body: JSON.stringify(endpoints)});
    if (card !== current) return;
    current.document = result.document;
    const identity = JSON.parse(result.document);
    $("card-identity").textContent = identity.egressId + " · " + identity.publicKey;
    const canvas = $("card-qr");
    canvas.hidden = !result.rows;
    if (result.rows) {
      canvas.width = canvas.height = result.rows.length + 8;
      const context = canvas.getContext("2d");
      context.fillStyle = "#fff";
      context.fillRect(0, 0, canvas.width, canvas.height);
      context.fillStyle = "#000";
      result.rows.forEach((row, y) => [...row].forEach((bit, x) => {
        if (bit === "1") context.fillRect(x + 4, y + 4, 1, 1);
      }));
    } else $("card-error").textContent = "Too large for one QR. Save the file instead.";
    $("card-output").hidden = false;
  } catch (error) {
    if (current === card) $("card-error").textContent = error.message;
  }
}

function downloadPublicJson(filename, documentText) {
  const link = document.createElement("a");
  link.download = filename;
  link.href = URL.createObjectURL(new Blob([documentText], {type: "application/json"}));
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

function bindDevices() {
  $("device-search").oninput = $("device-filter").onchange = renderDevices;
  $("device-add").onclick = () => openDevice();
  $("device-form").onsubmit = event => {
    event.preventDefault();
    changeDevice(review.staging ? "stage-key" : "enroll");
  };
  $("device-file").onchange = importRequest;
  $("device-id").oninput = $("device-key").oninput = () => {
    $("device-verify").querySelector("input").checked = false;
  };
  $("device-dialog").onclose = () => { review = null; };
  $("card-open").onclick = () => {
    $("card-form").reset();
    $("card-output").hidden = true;
    $("card-error").textContent = "";
    $("card-dialog").showModal();
  };
  $("enrollment-card").onclick = () => $("card-open").click();
  $("card-form").onsubmit = makeCard;
  $("card-addresses").oninput = () => { card = null; $("card-output").hidden = true; };
  $("card-dialog").onclose = () => { card = null; };
  $("card-copy").onclick = async () => {
    const current = card;
    if (!current?.document) return;
    try {
      await navigator.clipboard.writeText(current.document);
      if (card === current) $("card-error").textContent = t("Copied");
    } catch {
      if (card === current) $("card-error").textContent = t("Clipboard unavailable. Save the JSON file instead.");
    }
  };
  $("card-save").onclick = () => downloadPublicJson("connection.json",card.document);
  $("save-request").onclick = () => downloadPublicJson("request.json",$("public-request").value);
  for (const dialog of [$("device-dialog"), $("card-dialog")]) {
    dialog.querySelector(".close").onclick = () => dialog.close();
  }
}

// Standalone Ingress only. Enrollment on Egress remains a separate decision.
function resetEgresses() {
  $("saved-egresses").replaceChildren();
  $("request-fields").replaceChildren();
  $("enroll-cli").replaceChildren();
  $("save-request").disabled = true;
  for (const panel of document.querySelectorAll("#authorization-help, #authorization-help details")) panel.open = false;
  $("authorization-help").hidden = true;
  $("public-request").value = $("egress-alias").value = $("connection-json").value = "";
  $("add-server").querySelector("button").disabled = true;
  $("add-server").onsubmit = null;
}

function cardAddresses(endpoints) {
  return endpoints.map(({host, port}) => (host.includes(":") ? "[" + host + "]" : host) + ":" + port).join(", ");
}

function publicField(label, value) {
  const row = document.createElement("div");
  row.className = "public-field";
  const code = deviceElement("code", value);
  const copy = deviceElement("button", label);
  copy.type = "button";
  copy.className = "button small secondary";
  copy.onclick = async () => {
    const scope = context;
    try {
      await navigator.clipboard.writeText(value);
      if (scope === context) showNotice("Copied", "success");
    } catch {
      if (scope !== context || !code.isConnected) return;
      const selection = window.getSelection();
      selection.selectAllChildren(code);
      showNotice("Copy the selected text manually.");
    }
  };
  row.append(code, copy);
  return row;
}

function renderEgresses(snapshot) {
  const list = $("saved-egresses");
  list.replaceChildren();
  for (const entry of snapshot.items) {
    const row = document.createElement("div");
    row.className = "device-item";
    row.append(deviceElement("strong", entry.displayName ? entry.displayName + " · " + entry.name : entry.name), deviceElement("p", cardAddresses(entry.endpoints)), deviceElement("code", entry.publicKey));
    list.append(row);
  }
  const {v, kind, ingressId, publicKey} = snapshot.request || {};
  const valid = v === 1 && kind === "request" && typeof ingressId === "string" &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(ingressId) && typeof publicKey === "string" &&
    /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(publicKey) && !/^A+$/.test(publicKey);
  $("save-request").disabled = !valid;
  $("authorization-help").hidden = !valid;
  $("request-fields").replaceChildren();
  $("enroll-cli").replaceChildren();
  $("public-request").value = valid ? JSON.stringify({v,kind,ingressId,publicKey}) : t("Set up an Ingress identity and restart first.");
  if (valid) {
    $("request-fields").append(publicField("Copy device ID", ingressId), publicField("Copy fingerprint", publicKey));
    $("enroll-cli").append(publicField("Copy authorization command", "pathchordctl enroll add --ingress-id " + ingressId + " --public-key " + publicKey));
  }
  const submit = $("add-server").querySelector("button");
  submit.disabled = !snapshot.editable || !valid;
  $("add-server").onsubmit = async event => {
    event.preventDefault();
    if (submit.disabled || !canWrite("egresses")) return;
    const card = $("connection-json").value;
    const displayName = $("egress-alias").value.trim();
    if (displayName && !validDisplay(displayName)) return showNotice("Invalid display name","error");
    try {
      const value = JSON.parse(card);
      if (value.kind !== "connection" || !value.egressId || !value.publicKey) throw new Error();
      if (!confirm([value.egressId, value.publicKey, cardAddresses(value.endpoints),
        t("Verify the ID, fingerprint and addresses independently. Existing selectors may match this Egress. Add it?")].join("\n"))) return;
    } catch {
      return showNotice("Invalid connection card", "error");
    }
    submit.disabled = true;
    const scope = context;
    try {
      const updated = await api("/api/v1/egresses", {method:"POST",body:JSON.stringify({revision:snapshot.revision,card,verified:true,displayName:displayName || undefined})});
      $("egress-alias").value = $("connection-json").value = "";
      renderEgresses(updated);
      if (!routing.dirty && !editing) routing.revision = null;
      showNotice("Saved. Check the reload result and restart Ingress if required.", "success");
    } catch (error) {
      if (context === scope) {
        showNotice(error.message, "error");
        refreshAll();
      }
    }
  };
}
