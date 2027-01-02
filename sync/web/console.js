import QRCode from "qrcode";
import { parseStrict } from "../src/jcs.ts";
import { invitationFile } from "../src/invitation.ts";

const el = (id) => document.getElementById(id);
const dialog = document.querySelector("dialog");
const details = el("details");
const content = el("content");
const preserved =
  "Accepted local configuration and traffic grants remain in place.";
let token = "",
  namespace = "",
  info,
  access,
  tab,
  busy = false;

// All values, including Namespace and device names, are untrusted text.
function node(tag, ...children) {
  const result = document.createElement(tag);
  result.append(...children);
  return result;
}
function block(className, ...children) {
  const div = node("div", ...children);
  div.className = className;
  return div;
}
const text = (value) => node("p", value);
const note = (value) => node("small", value);
const title = (value) => node("h3", value);
const actions = (...buttons) => block("actions", ...buttons);
const json = (value) => node("pre", JSON.stringify(value, null, 2));

function button(label, fn, style = "") {
  const btn = node("button", label);
  btn.className = style;
  btn.type = "button";
  btn.onclick = () => run(fn, btn);
  return btn;
}
function edit(label, fields, save) {
  const submit = node("button", label);
  submit.className = "primary";
  const form = node("form", ...fields, submit);
  form.autocomplete = "off";
  form.onsubmit = (event) => {
    event.preventDefault();
    run(save, submit);
  };
  return form;
}
function field(label, type = "text", value = "") {
  const control = node(type === "textarea" ? "textarea" : "input");
  if (type !== "textarea") control.type = type;
  control.value = value;
  control.spellcheck = false;
  if (type === "number") {
    control.required = true;
    control.min = "0";
    control.max = Number.MAX_SAFE_INTEGER;
  }
  if (type === "text") {
    control.required = true;
    control.maxLength = 128;
  }
  return { control, label: node("label", label, control) };
}
function show(heading, ...children) {
  el("dialog-title").textContent = heading;
  el("message").textContent = "";
  details.replaceChildren(...children);
  if (!dialog.open) dialog.showModal();
  dialog.scrollTop = 0;
}
function close() {
  dialog.close();
  details.replaceChildren();
  el("dialog-title").textContent = el("message").textContent = "";
}
el("close").onclick = close;
dialog.oncancel = (e) => {
  e.preventDefault();
  if (!busy) close();
};
function clear() {
  close();
  token = namespace = "";
  info = access = tab = undefined;
  el("token").value = el("identity").value = "";
  for (const id of ["tabs", "content", "summary", "role", "name"])
    el(id).replaceChildren();
  el("workspace").hidden = el("logout").hidden = true;
  el("welcome").hidden = false;
}
el("logout").onclick = () => location.reload();
window.addEventListener("pagehide", clear);
window.addEventListener("pageshow", (e) => {
  if (e.persisted) location.reload();
});

// Serialize UI transitions so late replies cannot populate another session.
async function run(fn, source) {
  if (busy) return;
  busy = true;
  source.disabled = el("close").disabled = true;
  el("notice").textContent = el("message").textContent = "";
  try {
    await fn();
  } catch (error) {
    if (error.status === 401 || el("workspace").hidden) clear();
    el(dialog.open ? "message" : "notice").textContent = error.message;
  } finally {
    busy = false;
    source.disabled = el("close").disabled = false;
  }
}
const messages = {
  400: "Check the fields and try again.",
  401: "Token invalid, expired or revoked. " + preserved,
  403: "Permission, scope or expiry outside your grant. Refresh to check your access.",
  404: "Item unavailable. Refresh to check your access.",
  409: "This action conflicts with the current state. Refresh before continuing.",
  410: "View expired or history unavailable. Refresh before continuing.",
  412: "Data changed. Refresh and review the impact again.",
  413: "Request or response too large.",
  507: "Quota exhausted. No change was saved.",
};
async function request(path, method = "GET", payload, etag, requestId) {
  const headers = { Authorization: "Bearer " + token };
  if (method !== "GET")
    headers["Idempotency-Key"] = requestId ?? crypto.randomUUID();
  if (payload) headers["Content-Type"] = "application/json";
  if (etag) headers["If-Match"] = etag;
  const response = await fetch("/api/v1/" + path, {
    method,
    headers,
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
    body: payload && JSON.stringify(payload),
  });
  if (!response.ok)
    throw Object.assign(
      new Error(
        messages[response.status] ??
          "Service unavailable. Check the result before retrying.",
      ),
      { status: response.status },
    );
  return response;
}
const get = async (path) => (await request(path)).json();
const base = () => "namespaces/" + namespace;
const ns = (suffix) => base() + "/" + suffix;
const pagePath = (path, cursor) =>
  path + (cursor ? "?cursor=" + encodeURIComponent(cursor) : "");
async function listing(target, path, render) {
  let cursor;
  const more = button("Load more", load);
  async function load() {
    const data = await get(pagePath(path, cursor));
    more.remove();
    for (const item of data.items) target.append(render(item));
    if (!cursor && !data.items.length)
      target.append(text("No visible entries."));
    cursor = data.nextCursor;
    if (cursor) target.append(more);
  }
  await load();
}
async function refresh(next = tab) {
  close();
  content.replaceChildren();
  el("summary").replaceChildren();
  el("tabs").replaceChildren();
  let views;
  if (!namespace) {
    views = { Namespaces: instance, Retention: retention };
    el("role").textContent = "Root Token";
    el("name").textContent = "Sync Server";
  } else {
    access = await get(ns("access"));
    info = await get(base());
    const { grant } = access;
    el("role").textContent = access.fullAdmin
      ? "Full-scope Admin"
      : grant.permission === "admin"
        ? "Restricted Admin"
        : grant.permission + " access";
    el("name").textContent = info.name;
    el("summary").append(
      node("code", namespace),
      note(
        "Epoch " +
          info.epoch +
          " · " +
          info.mode +
          (info.frozen ? " · frozen" : ""),
      ),
      note(
        grant.name +
          " · " +
          (grant.expiresAt ?? "No expiry") +
          " · " +
          scopeText(grant.scope),
      ),
    );
    views = {
      Publications: () => publications(false),
      Proposals: () => publications(true),
    };
    if (grant.permission === "admin") views.Access = inventory;
    if (access.fullAdmin) views.Storage = storage;
    views.Exports = exportsView;
  }
  tab = Object.hasOwn(views, next) ? next : Object.keys(views)[0];
  for (const name of Object.keys(views)) {
    const btn = button(name, () => refresh(name));
    if (name === tab) btn.setAttribute("aria-current", "page");
    el("tabs").append(btn);
  }
  await views[tab]();
  el("logout").hidden = el("workspace").hidden = false;
  el("welcome").hidden = true;
}
el("refresh").onclick = (e) => run(refresh, e.currentTarget);
el("action").onchange = () => {
  const root = el("action").value === "root";
  el("identity").disabled = el("target").hidden = root;
  el("credential").textContent = root
    ? "Instance Root Token"
    : "Namespace Token";
  el("identity").value = el("token").value = "";
};
el("connect").onsubmit = (event) => {
  event.preventDefault();
  run(async () => {
    if (!window.isSecureContext)
      throw new Error("Connect over HTTPS or a loopback development address.");
    token = el("token").value.trim();
    el("token").value = "";
    namespace = el("identity").disabled ? "" : el("identity").value;
    await refresh();
  }, el("connect").querySelector("button"));
};

function usage(item) {
  function meter(label, used, max) {
    const bar = node("meter");
    bar.max = max;
    bar.value = used;
    return node(
      "label",
      label +
        " · " +
        used.toLocaleString() +
        " / " +
        max.toLocaleString() +
        " bytes",
      bar,
    );
  }
  return block(
    "usage",
    meter("Ordinary", item.usedBytes, item.quotaBytes),
    meter("Emergency reserve", item.reserveUsedBytes, item.reserveBytes),
  );
}
async function instance() {
  const list = block("card");
  const { namespaces, cleanup = [] } = await get("namespaces");
  for (const item of cleanup) list.append(note("Cleanup pending · " + item.ns));
  content.append(
    block("card", button("Create Namespace", create, "primary")),
    list,
  );
  if (!namespaces.length) list.append(text("No Namespaces yet."));
  for (const item of namespaces)
    list.append(
      block(
        "entry",
        node("div", title(item.name), note(item.namespaceId)),
        usage(item),
        button("Edit quota", () => quota(item)),
        button("Delete Namespace", () => retire(item)),
      ),
    );
}
function retire(item) {
  const confirmation = field("Type the Namespace UUID");
  const key = crypto.randomUUID();
  show(
    "Permanently delete Namespace",
    text(item.name + " · " + item.namespaceId),
    usage(item),
    text(
      "Back up the complete history first. This stops all access, discards staged imports and removes stored data. Local device copies and backups remain.",
    ),
    edit("Confirm deletion", [confirmation.label], async () => {
      if (confirmation.control.value !== item.namespaceId)
        throw Error("The UUID does not match.");
      await request(
        "namespaces/" + item.namespaceId,
        "DELETE",
        undefined,
        item.etag,
        key,
      );
      await refresh();
    }),
  );
}
function create() {
  const name = field("Namespace name");
  show(
    "Create Namespace",
    edit("Create", [name.label], async () => {
      const created = await (
        await request("namespaces", "POST", { name: name.control.value })
      ).json();
      issued(
        created.namespace.namespaceId,
        created.admin.token,
        "Initial Admin Token",
      );
    }),
  );
}
function quota(item) {
  const ordinary = field("Ordinary quota in bytes", "number", item.quotaBytes);
  const reserve = field(
    "Emergency reserve in bytes",
    "number",
    item.reserveBytes,
  );
  ordinary.control.min = reserve.control.min = "1";
  show(
    "Edit quota",
    text(item.name + " · " + item.namespaceId),
    edit("Save quota", [ordinary.label, reserve.label], async () => {
      await request(
        "namespaces/" + item.namespaceId + "/quota",
        "PUT",
        {
          quotaBytes: ordinary.control.valueAsNumber,
          reserveBytes: reserve.control.valueAsNumber,
        },
        item.etag,
      );
      await refresh();
    }),
  );
}
async function storage() {
  const totals = await get(ns("quota"));
  content.append(block("card", usage(totals)));
  await retention();
  if (!info.frozen)
    content.append(
      block(
        "card",
        title("Cleanup"),
        text(
          "Remove one batch of unprotected history outside the retention windows. This is permanent.",
        ),
        button("Review cleanup", () => {
          show(
            "Permanently remove eligible history?",
            text("Pinned revisions and protected records are retained."),
            button(
              "Run cleanup",
              async () => {
                const result = await (
                  await request(ns("retention/cleanup"), "POST")
                ).json();
                await refresh();
                show(
                  "Cleanup completed",
                  text(
                    result.removed +
                      " records removed · " +
                      result.freedBytes +
                      " bytes freed",
                  ),
                );
              },
              "danger",
            ),
          );
        }),
      ),
    );
}
async function retention() {
  const path = namespace ? ns("retention") : "retention";
  const response = await request(path);
  const settings = await response.json();
  const panel = block(
    "card",
    title(
      namespace
        ? settings.inherited
          ? "Inherited retention"
          : "Namespace retention"
        : "Instance retention defaults",
    ),
    text(
      "Keep history covered by either window. Protected records always remain.",
    ),
  );
  if (namespace)
    panel.append(
      text("Pinned revisions · " + (settings.pins.join(", ") || "None")),
    );
  const fields = Object.entries({
    keepLatest: "Latest revisions",
    keepDays: "History days",
    rejectedDays: "Rejected proposal days",
  }).map(([key, label]) => ({ key, ...field(label, "number", settings[key]) }));
  if (info?.frozen) {
    for (const { label, control } of fields) {
      control.disabled = true;
      panel.append(label);
    }
  } else
    panel.append(
      edit(
        namespace ? "Save override" : "Save defaults",
        fields.map((f) => f.label),
        async () => {
          await request(
            path,
            "PUT",
            Object.fromEntries(
              fields.map((f) => [f.key, f.control.valueAsNumber]),
            ),
            response.headers.get("etag"),
          );
          await refresh();
        },
      ),
    );
  content.append(panel);
}
const scopeText = (scope) =>
  scope === null
    ? "No resources"
    : scope
      ? JSON.stringify(scope)
      : "All resources";
function issued(id, value, heading, invitation) {
  const { label, control } = field("One-time display", "password", value);
  control.readOnly = true;
  const copy = button("Copy", async () => {
    try {
      await navigator.clipboard.writeText(control.value);
      copy.textContent = "Copied";
    } catch {
      control.type = "text";
      control.select();
    }
  });
  const buttons = actions(copy, button("Done", refresh));
  show(
    heading,
    note("Namespace " + id),
    text(
      "Save this credential privately before closing. It cannot be shown again.",
    ),
    label,
    buttons,
  );
  if (invitation) {
    details.prepend(
      text(
        "Unverified invitation · Expires " +
          invitation.expiresAt +
          ". Confirm fingerprints on the receiving device through a trusted channel.",
      ),
    );
    buttons.prepend(
      button("Download invitation", () =>
        download("invitation", JSON.stringify(invitation)),
      ),
    );
    const canvas = node("canvas");
    details.append(canvas);
    QRCode.toCanvas(canvas, JSON.stringify(invitation), { width: 420 }).catch(
      () =>
        canvas.replaceWith(
          text("Too large for QR. Download the invitation file."),
        ),
    );
  }
}
function issue(invite) {
  const name = field("Device name");
  const permission = node(
    "select",
    ...["read", "write", "admin"].map((value) => node("option", value)),
  );
  const expiry = field("Token expiry in local time", "datetime-local");
  const limit = access.fullAdmin ? null : access.grant.expiresAt;
  const scope = field(
    "Resource selector (optional JSON)",
    "textarea",
    access.grant.scope ? JSON.stringify(access.grant.scope) : "",
  );
  scope.control.placeholder =
    '{"kinds":["Egress"],"names":["home"],"namespaces":["default"],"labels":{"team":"a"}}';
  show(
    invite ? "Create invitation" : "Issue Token",
    edit(
      invite ? "Create invitation" : "Issue Token",
      [
        name.label,
        node("label", "Permission", permission),
        expiry.label,
        text(
          limit
            ? "Blank inherits your expiry of " + limit + "."
            : "Blank allows permanent access.",
        ),
        scope.label,
        text(
          access.fullAdmin
            ? "Blank grants access to all resources. An unrestricted Admin can manage this Namespace."
            : "Blank inherits your resource restrictions. Child Tokens remain dependent on your access.",
        ),
        ...(invite
          ? [
              text(
                "Single use · Redeem within 5 minutes. The receiver must verify identity independently.",
              ),
            ]
          : []),
      ],
      async () => {
        const grant = {
          name: name.control.value,
          permission: permission.value,
          expiresAt: expiry.control.value
            ? new Date(expiry.control.value).toISOString()
            : limit,
        };
        if (scope.control.value.trim()) {
          try {
            grant.scope = parseStrict(scope.control.value);
          } catch {
            throw new Error("Enter a valid JSON selector.");
          }
        }
        if (invite) {
          const response = await request(ns("invitations"), "POST", {
            grant,
            expiresAt: new Date(Date.now() + 300000).toISOString(),
          });
          const file = invitationFile(
            location.origin,
            namespace,
            info.epoch,
            await response.json(),
            null,
          );
          issued(namespace, file.secret, "Unverified invitation", file);
        } else {
          const data = await (
            await request(ns("tokens"), "POST", grant)
          ).json();
          issued(namespace, data.token, "Device Token");
        }
      },
    ),
  );
}
async function inventory() {
  const tokens = block("card", node("h2", "Device Tokens"));
  const invites = block("card", node("h2", "Invitations"));
  if (!info.frozen && access.grant.scope !== null) {
    const controls = actions(
      button("Issue Token", () => issue(false), "primary"),
    );
    if (location.protocol === "https:")
      controls.append(button("Create invitation", () => issue(true)));
    else controls.append(note("Invitation files and QR require HTTPS."));
    content.append(block("card", controls));
  }
  content.append(tokens, invites);
  await listing(tokens, ns("tokens"), (item) => {
    const identity = node(
      "div",
      title(item.grant.name + (item.tokenId === access.id ? " (you)" : "")),
      note(item.tokenId),
    );
    const grant = node(
      "div",
      item.grant.permission + " · " + item.state,
      note(item.grant.expiresAt ?? "No expiry"),
      note(item.emptyScope ? "No resources" : scopeText(item.grant.scope)),
    );
    if (item.issuerId)
      grant.append(
        note(
          (item.issuerId === access.id
            ? "Issued by you"
            : "Issuer " + item.issuerId) +
            " · " +
            item.dependency,
        ),
      );
    const entry = block("entry", identity, grant);
    if (!info.frozen && (access.fullAdmin || item.state === "active"))
      entry.append(button("Review revocation", () => preview(item)));
    return entry;
  });
  await listing(invites, ns("invitations"), (item) => {
    const { grant, expiresAt } = item.request;
    const entry = block(
      "entry",
      node("div", title(grant.name), note(item.invitationId)),
      node(
        "div",
        grant.permission + " · " + item.state,
        note("Issuer " + item.issuerId),
        note("Redeem by " + expiresAt),
        note(scopeText(grant.scope)),
      ),
    );
    if (!info.frozen && item.state === "pending")
      entry.append(
        button("Cancel invitation", () => {
          show(
            "Cancel invitation?",
            text(grant.name + " · " + item.invitationId),
            button(
              "Confirm cancellation",
              async () => {
                await request(ns("invitations/" + item.invitationId), "DELETE");
                await refresh();
              },
              "danger",
            ),
          );
        }),
      );
    return entry;
  });
}
// Only disclose identities the server returns to this administrator. Its
// impact totals also include affected descendants outside this inventory.
async function lineage(target, historical) {
  const issuers = new Map();
  for (const collection of ["tokens", "invitations"]) {
    let cursor;
    do {
      const page = await get(pagePath(ns(collection), cursor));
      for (const child of page.items) {
        if (
          !child.issuerId ||
          (!historical && child.dependency === "independent")
        )
          continue;
        if (!issuers.has(child.issuerId)) issuers.set(child.issuerId, []);
        issuers.get(child.issuerId).push(child);
      }
      cursor = page.nextCursor;
    } while (cursor);
  }
  const direct = [],
    further = [],
    invitations = [];
  const branch = new Set([target]);
  for (const issuer of branch) {
    for (const child of issuers.get(issuer) ?? []) {
      if (child.tokenId) {
        branch.add(child.tokenId);
        if (child.state === "active")
          (issuer === target ? direct : further).push(
            note(child.grant.name + " · " + child.tokenId),
          );
      } else if (child.state === "pending") {
        invitations.push(
          note(child.request.grant.name + " · " + child.invitationId),
        );
      }
    }
  }
  const list = node("div");
  for (const [label, entries] of [
    ["Directly issued", direct],
    ["Further descendants", further],
    ["Pending invitations", invitations],
  ]) {
    if (entries.length) list.append(title(label), ...entries);
  }
  return list;
}

async function preview(item, historical = false) {
  const path = ns("tokens/" + item.tokenId);
  const cascade = historical ? "historical" : "dependent";
  const query = "?cascade=" + cascade;
  const response = await request(path + "/impact" + query);
  const impact = await response.json();
  const visible = access.fullAdmin
    ? await lineage(item.tokenId, historical)
    : note(
        "Only your directly issued credentials are visible. Totals include further descendants.",
      );
  if (access.fullAdmin) {
    const current = await request(path + "/impact" + query);
    if (current.headers.get("etag") !== response.headers.get("etag"))
      throw new Error(messages[412]);
  }
  const controls = actions();
  if (access.fullAdmin)
    controls.append(
      button(
        historical ? "Review mandatory only" : "Review optional full cascade",
        () => preview(item, !historical),
      ),
    );
  if (impact.affectedTokens || impact.affectedInvitations)
    controls.append(
      button(
        historical ? "Revoke full lineage" : "Revoke mandatory set",
        async () => {
          await request(
            path + query,
            "DELETE",
            undefined,
            response.headers.get("etag"),
          );
          await refresh();
        },
        "danger",
      ),
    );
  show(
    historical ? "Optional full cascade" : "Mandatory cascade",
    title(item.grant.name),
    note(item.tokenId),
    text(
      historical
        ? "Revoke this Token and all historical descendants, including independent branches. Cancel pending invitations from affected issuers."
        : "Revoke this Token and dependent descendants. Independent branches retain access. Cancel pending invitations from affected issuers.",
    ),
    title(
      impact.affectedTokens +
        (impact.affectedTokens === 1
          ? " active Token · "
          : " active Tokens · ") +
        impact.affectedInvitations +
        (impact.affectedInvitations === 1
          ? " pending invitation"
          : " pending invitations"),
    ),
    visible,
    text(preserved),
    controls,
  );
}

function resourceName(change) {
  return (
    change.kind + " · " + change.metadata.namespace + "/" + change.metadata.name
  );
}
async function publications(pending) {
  const list = block(
    "card",
    node("h2", pending ? "Pending proposals" : "Publication history"),
  );
  content.append(list);
  await listing(list, ns(pending ? "commits" : "changes"), (item) => {
    const { change, revision } = item;
    return block(
      "entry",
      title((pending ? "Draft" : "r" + revision) + " · " + change.operation),
      node("div", resourceName(change), note(change.resourceId)),
      pending
        ? button("Inspect", () => proposal(item))
        : button("History", () => history(change.resourceId)),
    );
  });
}
async function proposal(item) {
  const { change } = item;
  show(
    "Pending proposal",
    title(resourceName(change)),
    note("Commit " + item.commitId),
    json(change),
  );
  if (change.base?.revision) {
    details.append(
      button("Compare with base", async () => {
        let cursor;
        do {
          const page = await get(
            pagePath(
              ns("resources/" + change.resourceId + "/revisions"),
              cursor,
            ),
          );
          const base = page.items.find(
            (i) => i.revision === change.base.revision,
          );
          if (base) return compare(base, item);
          cursor = page.nextCursor;
        } while (cursor);
        throw new Error("Base unavailable.");
      }),
    );
  }
}
function compare(before, after) {
  function side(item) {
    const { operation, kind, metadata, content } = item.change;
    return node(
      "div",
      title(item.revision ? "Revision " + item.revision : "Proposal"),
      json({ operation, kind, metadata, content }),
    );
  }
  show(
    "Compare versions",
    note(before.change.resourceId),
    block("split", side(before), side(after)),
  );
}
async function history(id) {
  const path = ns("resources/" + id);
  const manage = access.fullAdmin && !info.frozen;
  const pins = manage ? (await get(ns("retention"))).pins : [];
  const list = node("div");
  const from = node("select"),
    to = node("select");
  const diff = edit(
    "Compare",
    [block("split", node("label", "From", from), node("label", "To", to))],
    async () => {
      if (Number(from.value) >= Number(to.value))
        throw new Error("Choose a later revision to compare against.");
      const { before, after } = await get(
        path + "/diff?from=" + from.value + "&to=" + to.value,
      );
      compare(before, after);
    },
  );
  diff.hidden = true;
  await listing(list, path + "/revisions", ({ change, revision }) => {
    from.append(node("option", revision));
    to.append(node("option", revision));
    to.value = String(revision);
    diff.hidden = from.length < 2;
    const controls = actions(
      button("Inspect", () => show("Revision " + revision, json(change))),
    );
    if (manage) {
      const pinned = pins.includes(revision);
      controls.append(
        button(pinned ? "Unpin" : "Pin", async () => {
          await request(path + "/pins", "PUT", {
            version: { namespaceId: namespace, epoch: info.epoch, revision },
            pinned: !pinned,
          });
          await history(id);
        }),
      );
      if (change.operation !== "delete")
        controls.append(
          button("Restore", () => {
            show(
              "Prepare restore draft",
              text(
                "Download an unsigned Commit for the whole atomic group at revision " +
                  revision +
                  ". Review, validate and sign on your client before publishing a new revision.",
              ),
              warning(),
              button(
                "Download draft",
                async () => {
                  const draft = await get(
                    path + "/revisions/" + revision + "/restore",
                  );
                  download("restore", JSON.stringify(draft));
                  close();
                },
                "primary",
              ),
            );
          }),
        );
    }
    return block(
      "entry",
      title("r" + revision + " · " + change.operation),
      note(resourceName(change)),
      controls,
    );
  });
  show(
    "Resource history",
    note(id),
    ...(manage ? [text("Pins protect an entire revision.")] : []),
    diff,
    list,
  );
}
function download(kind, ...parts) {
  const url = URL.createObjectURL(
    new Blob(parts, { type: "application/json" }),
  );
  const link = node("a");
  link.href = url;
  link.download = "pathchord-" + kind + "-" + namespace + ".json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
}
function warning() {
  return block(
    "warning",
    "Destination · This device. Downloads may contain subscriptions, proxy credentials and other sensitive data. Store them privately.",
  );
}
async function partial() {
  const items = [];
  let cursor;
  do {
    const page = await get(pagePath(ns("export"), cursor));
    items.push(...page.items);
    cursor = page.nextCursor;
  } while (cursor);
  download(
    "partial",
    JSON.stringify({
      complete: false,
      namespaceId: namespace,
      epoch: info.epoch,
      items,
    }),
  );
}
async function backup() {
  const archive = await (
    await request(ns("exports"), "POST", { epoch: info.epoch, confirmed: true })
  ).json();
  if (
    !archive.complete ||
    archive.namespaceId !== namespace ||
    archive.epoch !== info.epoch ||
    !archive.chunks.length
  )
    throw new Error("Incomplete archive.");
  const parts = ['{"archive":', JSON.stringify(archive), ',"chunks":['];
  for (const [index, expected] of archive.chunks.entries()) {
    el("message").textContent =
      "Downloading chunk " + (index + 1) + " of " + archive.chunks.length;
    const data = await (
      await request(ns("exports/" + archive.digest + "/chunks/" + index))
    ).arrayBuffer();
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    if (
      Array.from(hash, (v) => v.toString(16).padStart(2, "0")).join("") !==
      expected
    )
      throw new Error("Archive chunk failed integrity verification.");
    const bytes = new Uint8Array(data);
    let binary = "";
    for (let i = 0; i < bytes.length; i += 8192)
      binary += String.fromCharCode(...bytes.subarray(i, i + 8192));
    if (index) parts.push(",");
    parts.push(new Blob([JSON.stringify(btoa(binary))]));
  }
  download("backup", new Blob([...parts, "]}"]));
}
function exportsView() {
  function option(label, description, action) {
    return block(
      "card",
      title(label),
      text(description),
      button("Prepare " + label.toLowerCase(), () => {
        show(
          label,
          text(info.name + " · " + namespace),
          text(description),
          warning(),
          button(
            "Confirm download",
            async () => {
              await action();
              close();
            },
            "primary",
          ),
        );
      }),
    );
  }
  content.append(
    option(
      "Partial export",
      "Visible resource history only. This file cannot restore a Namespace.",
      partial,
    ),
  );
  if (access.fullAdmin)
    content.append(
      option(
        "Complete backup",
        "All retained current, historical and pending data, including evidence and pins. API credentials are excluded.",
        backup,
      ),
    );
}
