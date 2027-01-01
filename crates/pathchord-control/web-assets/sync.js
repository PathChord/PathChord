// The role owns previews and generation checks. Keep the sync generation
// separate from the configuration, authorization and observation counters.
const syncPanel = (() => {
  const labels = {
    diff: "Pending changes", history: "History", fetch: "Fetch", pull: "Pull",
    review: "Review group", merge: "Merge edits", restore: "Restore locally",
    localize: "Keep locally", link: "Rebind group", detach: "Detach source",
    push: "Push", cancel: "Cancel commit", commit: "Commit local edit",
  };
  const previewed = new Set(["review", "merge", "restore", "localize", "link", "detach"]);
  const allowed = op => grants?.sync_operations?.includes("sync." + op);
  let generation, sequence = 0, busy = false;
  const element = (tag, text, style) => {
    const result = document.createElement(tag);
    if (style) result.className = style;
    if (text != null) result.textContent = text;
    return result;
  };
  const note = text => element("p",text);
  const code = text => element("span",text,"mono");
  const actions = () => element("div",null,"row-actions");
  const resource = key => [key.namespace || "default",key.kind,key.name].join("/");
  function close() {
    $("sync-review").close();
    $("sync-detail").replaceChildren();
    $("sync-review-title").textContent = $("sync-error").textContent = "";
    $("sync-confirm").onclick = null;
  }
  function reset() {
    sequence++;
    generation = undefined;
    busy = false;
    close();
    $("sync-sources").replaceChildren();
    $("sync-changes").replaceChildren();
    $("sync-sources").inert = $("sync-changes").inert = false;
  }
  async function run(callback) {
    if (busy) return;
    busy = true;
    const current = ++sequence;
    const scope = context;
    $("sync-sources").inert = $("sync-changes").inert = true;
    $("sync-confirm").disabled = $("sync-back").disabled = true;
    try {
      await callback();
    } catch (error) {
      if (current !== sequence || scope !== context) return;
      if ([403,409,410].includes(error.status)) {
        reset();
        refreshAll();
      }
      showNotice(error.status === 409 ? "The source changed. Review again." : error.message, "error");
    } finally {
      if (scope === context && current === sequence) {
        busy = false;
        $("sync-sources").inert = $("sync-changes").inert = false;
        $("sync-confirm").disabled = $("sync-back").disabled = false;
      }
    }
  }
  async function send(op, body, writing = false) {
    if (!allowed(op)) throw new Error(t("Access denied. Check the token and permissions."));
    const started = sequence, owner = context;
    const headers = writing ? {"X-PathChord-Generation": String(generation)} : {};
    const reply = await api("/api/v1/sync/" + op, {
      method:"POST", body:JSON.stringify(body), headers,
    }, true);
    if (started !== sequence || owner !== context || !allowed(op))
      throw Object.assign(new Error(), {status:409});
    if (reply.observed_generation?.scope !== "sync" || !Number.isSafeInteger(reply.observed_generation.value))
      throw new Error(t("Invalid response"));
    if (!writing && op !== "status" && generation !== reply.observed_generation.value)
      throw Object.assign(new Error(),{status:409});
    return reply;
  }
  function add(row, op, body, title = "", style = "secondary") {
    if (!allowed(op) || (previewed.has(op) && !allowed("preview"))) return;
    const button = element("button",t(labels[op]),"button small " + style);
    button.type = "button";
    button.onclick = () => run(async () => {
      if (op === "diff" || op === "history") {
        const result = (await send(op,body)).result;
        changes(op, body.source, result.items);
      } else {
        const detail = previewed.has(op)
          ? (await send("preview", {operation:"sync." + op, body})).result : null;
        if (previewed.has(op) && (!detail?.preview_id || detail.source !== body.source))
          throw new Error(t("Invalid response"));
        review(op, body, title, detail);
      }
    });
    row.append(button);
  }
  function review(op, body, title, detail) {
    const panel = $("sync-detail");
    const dialog = $("sync-review");
    const expected = generation;
    $("sync-review-title").textContent = t(labels[op]);
    panel.replaceChildren(code(body.source), code(title));
    if (body.confirm_delete) panel.append(note(t("This group includes an explicit deletion.")));
    if (op === "detach") panel.append(note(t("Keep exclusive configuration locally and remove grants from this source.")));
    if (op === "localize") panel.append(note(t("Stop synchronization for this resource. Existing trust decisions remain.")));
    if (op === "push") panel.append(note(t("Send only this commit to the selected Namespace.")));
    if (op === "commit") panel.append(note(t("Create an unsigned local commit.")));
    if (body.identity) {
      const peer = detail?.identity;
      if (!peer?.fingerprint) throw new Error(t("Invalid response"));
      panel.append(element("strong",peer.role + " · " + peer.peer + " → " + peer.target), code(peer.fingerprint),
        note(t("Confirm the fingerprint independently before granting access.")));
    }
    if (detail?.group_digest) panel.append(code(detail.group_digest));
    for (const edit of detail?.discarded_edits ?? []) {
      panel.append(note(t(edit.pending_delete ? "Discard staged deletion" : "Discard local edits") + " · " + resource(edit.resource)));
    }
    const list = element("ul");
    for (const change of detail?.changes ?? []) {
      const item = element("li",resource(change) + " · " + change.operation);
      item.append(code(change.digest));
      list.append(item);
    }
    for (const row of detail?.changes ? [] : detail?.resources ?? detail?.affected ?? []) {
      const key = row.resource || row;
      list.append(element("li",resource(key) + (row.dirty ? " · " + t("Local edits") : "") +
        (row.shared ? " · " + t("Shared") : "")));
    }
    if (list.childElementCount) panel.append(list);
    $("sync-back").onclick = close;
    dialog.oncancel = e => { e.preventDefault(); if (!busy) close(); };
    $("sync-confirm").onclick = () => run(async () => {
      if (generation !== expected) throw Object.assign(new Error(),{status:409});
      // Close before dispatch. Never resend automatically after a timeout.
      close();
      const result = await send(op, detail ? {...body,preview_id:detail.preview_id} : body, true);
      showNotice(result.result?.activation === "pending_reload" ? "Saved. Check reload diagnostics for the active state." : "Completed");
      $("sync-changes").replaceChildren();
      generation = undefined;
      $("sync-sources").replaceChildren();
      await refresh(true);
    });
    dialog.showModal();
  }
  function changes(op, source, items) {
    const panel = $("sync-changes");
    panel.replaceChildren(element("h2",t(labels[op])),code(source));
    if (!items?.length) panel.append(note(t("No changes")));
    for (const item of items ?? []) {
      const key = item.change;
      const row = element("div",null,"sync-card");
      const identity = {namespace:key.namespace || "default",kind:key.kind,name:key.name};
      row.append(element("strong",resource(identity)),code([t("Revision") + " " + item.revision,key.operation,item.commit_id].join(" · ")),code(key.digest));
      const buttons = actions();
      const group_id = item.group_id || key.group_id;
      if (item.truncated) row.append(note(t("Incomplete group. Review the source filters.")));
      else if (group_id) {
        const group = {source, commit_id:item.commit_id, group_id};
        const title = [resource(identity),item.commit_id,group_id].join(" · ");
        const deleting = items.some(other => other.commit_id === item.commit_id &&
          (other.group_id || other.change.group_id) === group_id && other.change.operation === "delete");
        if (key.kind === "DeviceGrant") {
          if (!deleting && !item.unlinked && grants.sync_peer_review) add(buttons,"review",{...group,identity:true},title);
        } else if (deleting && !item.unlinked && item.revision > item.applied)
          add(buttons,"review",{...group,confirm_delete:true},title,"danger");
        else if (item.unlinked) add(buttons,"link",group,title);
        else {
          if (item.revision > item.applied) add(buttons,"review",group,title);
          if (item.applied) {
            add(buttons,"merge",group,title);
            add(buttons,"restore",group,title);
          }
        }
      }
      if (key.kind !== "DeviceGrant" && item.applied && !item.unlinked) {
        add(buttons,"localize",{source,resource:identity},resource(identity));
        add(buttons,"commit",{source,resources:[identity]},resource(identity));
      }
      row.append(buttons);
      panel.append(row);
    }
    panel.scrollIntoView({block:"nearest"});
  }
  function render(reply) {
    const sources = reply.result?.sources;
    if (!Array.isArray(sources)) throw new Error(t("Invalid response"));
    if (generation !== reply.observed_generation.value) $("sync-changes").replaceChildren();
    generation = reply.observed_generation.value;
    const panel = $("sync-sources");
    panel.replaceChildren();
    const state = reply.result.workspace;
    if (state) {
      const versions = [[t("Saved configuration"),state.persisted],[t("Active configuration"),state.active],[t("Restart required"),state.pending_restart]];
      panel.append(note(versions.filter(([,n])=>n!=null).map(([label,n])=>label+" "+n).join(" · ")));
    }
    if (!sources.length) panel.append(note(t("No sources. Add a Namespace with pathchordctl sync.")));
    for (const item of sources) {
      const card = element("div",null,"sync-card");
      card.append(element("h2",item.origin),code(item.source),note([item.mode, item.direction, t("Revision") + " " + item.head, t("Staged") + " " + item.staged].join(" · ")),code("Epoch " + item.epoch));
      if (item.uploads_paused) card.append(note(t("Uploads paused")));
      const row = actions();
      for (const op of ["diff","history","fetch","pull","detach"]) {
        if (item.direction === "push" && op === "pull") continue;
        add(row,op,{source:item.source},item.origin);
      }
      card.append(row);
      for (const d of item.deliveries ?? []) {
        const entry = element("div",null,"sync-record");
        entry.append(code(d.commit_id),element("span",d.status,"tag"));
        const controls = actions();
        const body = {source:item.source,commit_id:d.commit_id};
        if (d.status === "ready" && !item.uploads_paused && item.direction !== "pull") add(controls,"push",body,d.commit_id);
        if (["ready","waiting","held"].includes(d.status)) add(controls,"cancel",body,d.commit_id,"danger");
        entry.append(controls);
        card.append(entry);
      }
      panel.append(card);
    }
  }
  function refresh(force = false) {
    if ((busy && !force) || $("sync-review").open || !allowed("status")) return;
    const current = sequence;
    return observe("sync", () => send("status",{}), reply => { if (current === sequence) render(reply); });
  }
  return {reset, refresh};
})();
