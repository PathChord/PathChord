import {
  actions,
  button,
  group,
  node,
  section,
  showDialog,
  run,
  t,
  errorText,
} from "./app.js";

type Key = { namespace: string; kind: string; name: string };
type Item = {
  commit_id: string;
  revision: number;
  applied: number;
  truncated: boolean;
  unlinked: boolean;
  change: Key & {
    sensitive?: boolean;
    group_id: string;
    operation: string;
    digest: string;
  };
};
type Source = {
  recovery?: string;
  sharing?: { class: string; direction: string; enabled: boolean }[];
  source: string;
  origin: string;
  epoch: string;
  head: number;
  direction: string;
  mode: string;
  staged: number;
  uploads_paused: boolean;
  deliveries: { commit_id: string; status: string }[];
};
type Body = Record<string, unknown>;
type Detail = {
  previous?: { epoch: string; revision: number };
  proposed?: { epoch: string; revision: number };
  decision?: string;
  decision_digest?: string;
  plan_digest?: string;
  original_digest?: string;
  held?: number;
  total?: number;
  denial_count?: number;
  local_denials?: unknown[];
  unresolved_mappings?: number;
  destinations?: { host: string; port?: number; protocol?: string }[];
  identity?: {
    peer: string;
    role: string;
    target: string;
    fingerprint: string;
    expires_at_ms?: number;
  };
  source: string;
  preview_id: string;
  changes?: Item["change"][];
  group_digest?: string;
  affected?: { resource: Key; dirty: boolean; shared: boolean }[];
  discarded_edits?: { resource: Key; pending_delete: boolean }[];
};
type Result = {
  sources: Source[];
  items: Item[];
  activation?: string;
  matrix?: boolean[][];
  expires?: string;
};
type Reply = { generation: number; result: Result & Detail };
const identity = (k: Key) =>
  [k.namespace || "default", k.kind, k.name].join("/");
const label = (op: string) =>
  (
    ({
      recover: t("Review recovery", "审核恢复"),
      trust: t("Change sharing", "更改共享许可"),
      diff: t("Pending changes", "待处理变更"),
      history: t("History", "历史记录"),
      fetch: t("Fetch", "获取更新"),
      pull: t("Pull", "拉取"),
      detach: t("Detach source", "解除同步来源"),
      review: t("Review group", "审核变更组"),
      merge: t("Merge edits", "合并修改"),
      restore: t("Restore locally", "在本地恢复"),
      localize: t("Keep locally", "转为本地资源"),
      link: t("Rebind group", "重新绑定变更组"),
      commit: t("Commit edit", "提交修改"),
      push: t("Push", "推送"),
      cancel: t("Cancel commit", "取消提交"),
      configure: t("Add source", "添加来源"),
      join: t("Join source", "加入来源"),
      invite: t("Invite reader", "邀请只读设备"),
    }) as Record<string, string>
  )[op];

export function syncSection(writable: boolean) {
  const list = group("stack"),
    changes = group("stack"),
    notice = node("p", "", "muted");
  const panel = section(
    t("Configuration sync", "配置同步"),
    notice,
    list,
    changes,
  );
  panel.classList.add("sync-settings");
  let generation: number | undefined,
    busy = false;
  const task = async (fn: () => Promise<void>) => {
    if (busy || !panel.isConnected) return;
    busy = panel.inert = true;
    try {
      await fn();
    } catch (e) {
      notice.textContent = errorText(e);
      if (e === "conflict") {
        generation = undefined;
        changes.replaceChildren();
        list.replaceChildren();
      }
    } finally {
      busy = panel.inert = false;
    }
  };
  const call = async (
    op: string,
    body: Body = {},
    mode: "read" | "preview" | "write" = "read",
  ) => {
    if (mode !== "read" && (!writable || generation === undefined))
      throw "denied";
    const reply = await run<Reply>("sync", {
      command: {
        operation: "sync." + op,
        body,
        preview: mode === "preview",
        generation: mode === "write" ? generation : undefined,
      },
    });
    if (!panel.isConnected) throw "cancel";
    if (!Number.isSafeInteger(reply?.generation) || !reply.result)
      throw "incompatible";
    if (op !== "status" && mode !== "write" && reply.generation !== generation)
      throw "conflict";
    return reply;
  };
  const modal = (
    title: string,
    content: HTMLElement,
    confirm: string,
    fn: () => unknown,
  ) => {
    const ok = showDialog(title, content, confirm),
      dialog = ok.closest("dialog")!;
    ok.onclick = () => {
      if (!panel.isConnected) return;
      void Promise.resolve(fn()).catch(
        (e) => (notice.textContent = errorText(e)),
      );
    };
    dialog.addEventListener(
      "close",
      () => {
        content.replaceChildren();
        ok.onclick = null;
      },
      { once: true },
    );
    return dialog;
  };
  function invitation(result: Result) {
    const rows = result.matrix!,
      canvas = node("canvas"),
      size = rows.length;
    canvas.width = canvas.height = (size + 8) * 5;
    canvas.style.maxWidth = "100%";
    const c = canvas.getContext("2d")!;
    c.fillStyle = "white";
    c.fillRect(0, 0, canvas.width, canvas.height);
    c.fillStyle = "black";
    rows.forEach((r, y) =>
      r.forEach((dark, x) => {
        if (dark) c.fillRect((x + 4) * 5, (y + 4) * 5, 5, 5);
      }),
    );
    const dialog = modal(
      label("invite"),
      group(
        "stack",
        node(
          "p",
          t("Single use. Share privately.", "仅可使用一次，请私下出示。"),
        ),
        node("code", result.expires),
        canvas,
      ),
      t("Done", "完成"),
      () => dialog.close(),
    );
  }
  async function write(op: string, body: Body, expected: number) {
    if (expected !== generation) throw "conflict";
    const reply = await call(op, body, "write");
    generation = undefined;
    changes.replaceChildren();
    list.replaceChildren();
    if (reply.result.matrix) invitation(reply.result);
    await load();
    notice.textContent =
      reply.result.activation === "pending_reload"
        ? t("Saved. Reload to activate.", "已保存，重新加载后生效。")
        : t("Completed", "已完成");
  }
  function action(op: string, body: Body, subject: string) {
    return button(label(op), () =>
      task(async () => {
        if (op === "diff" || op === "history") {
          const items = (await call(op, body)).result.items;
          changes.replaceChildren(
            node("h3", label(op)),
            node("code", String(body.source)),
          );
          if (!items.length)
            changes.append(node("p", t("No changes", "没有变更")));
          for (const item of items) {
            const { kind, name, namespace, group_id, operation, digest } =
              item.change;
            const key = { kind, name, namespace: namespace || "default" },
              src = { source: body.source };
            const row = group(
              "stack",
              node("strong", identity(key)),
              node("p", operation + " · " + item.revision),
              node("code", digest),
            );
            if (item.truncated)
              row.append(
                node(
                  "p",
                  t(
                    "Incomplete group. Check filters.",
                    "变更组不完整，请检查筛选条件。",
                  ),
                ),
              );
            else if (writable && group_id) {
              const groupBody = { ...src, commit_id: item.commit_id, group_id };
              const sensitive = items.some(
                (i) =>
                  i.commit_id === item.commit_id &&
                  i.change.group_id === group_id &&
                  i.change.sensitive,
              );
              const approval = sensitive
                ? { ...groupBody, accept_sensitive: true }
                : groupBody;
              const buttons = actions();
              const deleting = items.some(
                (i) =>
                  i.commit_id === item.commit_id &&
                  i.change.group_id === group_id &&
                  i.change.operation === "delete",
              );
              if (kind === "DeviceGrant" && !deleting && !item.unlinked)
                buttons.append(
                  action(
                    "review",
                    { ...groupBody, identity: true },
                    identity(key),
                  ),
                );
              else if (item.unlinked && !deleting)
                buttons.append(action("link", groupBody, identity(key)));
              else if (!item.unlinked) {
                if (item.revision > item.applied)
                  buttons.append(
                    action(
                      "review",
                      deleting
                        ? { ...approval, confirm_delete: true }
                        : approval,
                      identity(key),
                    ),
                  );
                if (item.applied && !deleting)
                  buttons.append(
                    action("merge", groupBody, identity(key)),
                    action("restore", groupBody, identity(key)),
                    action(
                      "localize",
                      { ...src, resource: key },
                      identity(key),
                    ),
                    action(
                      "commit",
                      { ...src, resources: [key] },
                      identity(key),
                    ),
                  );
              }
              row.append(buttons);
            }
            changes.append(row);
          }
          changes.scrollIntoView({ block: "nearest" });
          return;
        }
        const expected = generation!;
        if (op === "invite")
          body.expires_at = new Date(Date.now() + 600000).toISOString();
        const detail = [
          "recover",
          "trust",
          "review",
          "merge",
          "restore",
          "localize",
          "link",
          "detach",
        ].includes(op)
          ? (await call(op, body, "preview")).result
          : null;
        if (detail && (!detail.preview_id || detail.source !== body.source))
          throw "incompatible";
        const review = group(
          "stack",
          node("strong", subject),
          node("code", String(body.source)),
        );
        if (body.sharing || body.accept_sensitive)
          review.append(
            node(
              "p",
              t(
                "The server and authorized readers can see shared values, including old revisions. Signatures do not encrypt them.",
                "服务端和授权读者可见共享值，包括历史版本。签名不会加密这些值。",
              ),
            ),
          );
        for (const dest of detail?.destinations ?? [])
          review.append(
            node(
              "code",
              [dest.protocol, dest.host, dest.port].filter(Boolean).join(" · "),
            ),
          );
        if (body.confirm_delete)
          review.append(
            node(
              "p",
              t("This group includes a deletion.", "此变更组包含删除操作。"),
            ),
          );
        if (op === "detach")
          review.append(
            node(
              "p",
              t(
                "Keep exclusive resources locally and remove this source.",
                "将独有资源保存在本地，并移除此来源。",
              ),
            ),
          );
        if (body.identity) {
          const peer = detail?.identity;
          if (!peer?.fingerprint) throw "incompatible";
          review.append(
            node("strong", peer.role + " · " + peer.peer + " → " + peer.target),
            node("code", peer.fingerprint),
            node(
              "p",
              t(
                "Confirm the fingerprint independently before granting access.",
                "请独立核实指纹，再授予访问权限。",
              ),
            ),
          );
        }
        if (detail?.group_digest)
          review.append(node("code", detail.group_digest));
        for (const change of detail?.changes ?? [])
          review.append(
            node("p", identity(change) + " · " + change.operation),
            node("code", change.digest),
          );
        for (const edit of detail?.discarded_edits ?? [])
          review.append(
            node(
              "p",
              t("Discard local edit", "放弃本地修改") +
                " · " +
                identity(edit.resource),
            ),
          );
        if (!detail?.changes)
          for (const item of detail?.affected ?? [])
            review.append(
              node(
                "p",
                identity(item.resource) +
                  (item.dirty ? t(" · Local edits", " · 本地修改") : ""),
              ),
            );
        if (op === "recover" && detail) {
          const phase = String(body.action);
          review.append(
            node("strong", detail.decision ?? "offline"),
            node(
              "p",
              t("Previous Epoch", "原 Epoch") +
                " · " +
                detail.previous?.epoch +
                " #" +
                detail.previous?.revision,
            ),
            node(
              "p",
              t("Proposed Epoch", "拟议 Epoch") +
                " · " +
                (detail.proposed?.epoch ?? "—") +
                " #" +
                (detail.proposed?.revision ?? "—"),
            ),
            node(
              "p",
              t("Held deliveries", "暂停投递") +
                " · " +
                detail.held +
                " · " +
                t("Denials", "拒绝记录") +
                " · " +
                (detail.denial_count ?? "—") +
                " · " +
                t("Unresolved mappings", "未解决映射") +
                " · " +
                detail.unresolved_mappings,
            ),
            node(
              "code",
              detail.decision_digest ??
                detail.original_digest ??
                detail.plan_digest ??
                "",
            ),
          );
          if (phase === "inspect" || phase === "resume") {
            const inspect = modal(label(op), review, t("Close", "关闭"), () =>
              inspect.close(),
            );
            const choose = (actionName: string, title: string, page = 0) =>
              button(title, () => {
                inspect.close();
                action(
                  "recover",
                  { source: body.source, action: actionName, page },
                  subject,
                ).click();
              });
            const page = Number(body.page ?? 0);
            if (page > 0)
              review.append(choose(phase, t("Previous", "上一页"), page - 1));
            if ((page + 1) * 32 < (detail.total ?? 0))
              review.append(choose(phase, t("Next", "下一页"), page + 1));
            review.append(choose("defer", t("Defer recovery", "稍后恢复")));
            if (
              detail.decision === "review_epoch" ||
              detail.decision === "review_current"
            )
              review.append(
                choose("confirm", t("Accept recovery", "接受恢复")),
              );
            if (detail.decision === "enroll_new_uuid")
              review.append(
                node(
                  "p",
                  t(
                    "Keep this source frozen. Enroll a new Namespace separately.",
                    "保持此来源冻结，单独登记新 Namespace。",
                  ),
                ),
              );
            return;
          }
          review.append(
            node(
              "strong",
              phase === "defer"
                ? t("Pause synchronization", "暂停同步")
                : t("Accept this reviewed recovery", "接受此恢复方案"),
            ),
          );
        }
        const dialog = modal(label(op), review, t("Confirm", "确认"), () => {
          dialog.close();
          return task(() =>
            write(
              op,
              detail ? { ...body, preview_id: detail.preview_id } : body,
              expected,
            ),
          );
        });
      }),
    );
  }
  function configure() {
    const expected = generation!,
      form = group("stack");
    const input = (name: string, kind: string) => {
      const field = node("input");
      field.type = kind;
      field.autocomplete = "off";
      const wrap = node("label", name);
      wrap.append(field);
      form.append(wrap);
      return field;
    };
    const origin = input(t("HTTPS origin", "HTTPS 来源地址"), "url"),
      ns = input("Namespace UUID", "text"),
      token = input(t("Device token", "设备令牌"), "password");
    const dialog = modal(label("configure"), form, t("Connect", "连接"), () => {
      const settings = {
        origin: origin.value.trim(),
        namespaceId: ns.value.trim(),
        direction: "manual",
      };
      const secret = token.value.trim();
      token.value = "";
      dialog.close();
      return task(() =>
        write("configure", { settings, token: secret }, expected),
      );
    });
  }
  async function join(image: boolean) {
    const expected = generation!;
    const info = await run<{
      origin: string;
      source: string;
      epoch: string;
      permission: string;
      expires: string;
      handle: string;
    }>("syncImport", { image });
    if (!panel.isConnected) return;
    let accepted = false;
    const dialog = modal(
      label("join"),
      group(
        "stack",
        node("strong", info.origin),
        node("code", info.source),
        node("code", info.epoch),
        node("p", info.permission + " · " + info.expires),
        node(
          "p",
          t(
            "Verify this source independently. Joining grants no local trust.",
            "请独立核实来源。加入不会授予本地信任。",
          ),
        ),
      ),
      label("join"),
      () => {
        accepted = true;
        dialog.close();
        return task(() =>
          write(
            "join",
            {
              invitation: {
                kind: "pathchord-sync-invitation",
                version: 1,
                handle: info.handle,
              },
            },
            expected,
          ),
        );
      },
    );
    dialog.addEventListener(
      "close",
      () => {
        if (!accepted) void run("clearSyncInvitation").catch(() => {});
      },
      { once: true },
    );
  }
  async function load() {
    const reply = await call("status");
    generation = reply.generation;
    list.replaceChildren();
    changes.replaceChildren();
    if (writable)
      list.append(
        actions(
          button(label("configure"), configure, true),
          button(t("Import invitation", "导入邀请"), () =>
            task(() => join(false)),
          ),
          button(t("Scan QR image", "扫描二维码图片"), () =>
            task(() => join(true)),
          ),
        ),
      );
    if (!reply.result.sources.length)
      list.append(node("p", t("No sync sources", "暂无同步来源")));
    for (const item of reply.result.sources) {
      const src = { source: item.source };
      const buttons = actions(
        action("diff", src, item.origin),
        action("history", src, item.origin),
      );
      const card = group(
        "stack",
        node("strong", item.origin),
        node("code", item.source),
        node(
          "p",
          item.mode +
            " · " +
            item.direction +
            " · " +
            t("Revision ", "版本 ") +
            item.head +
            " · " +
            t("Staged ", "待处理 ") +
            item.staged,
        ),
        buttons,
      );
      if (item.uploads_paused)
        card.append(node("p", t("Uploads paused", "上传已暂停")));
      if (writable) {
        buttons.append(
          action(
            "recover",
            {
              ...src,
              action: item.recovery === "deferred" ? "resume" : "inspect",
            },
            item.origin,
          ),
        );
        const sharing = document.createElement("details");
        sharing.append(
          node("summary", t("Sensitive data sharing", "敏感数据共享")),
        );
        for (const [kind, title] of [
          ["proxy_credentials", t("Proxy credentials", "代理凭据")],
          ["subscription", t("Whole subscriptions", "完整订阅")],
          ["headers", t("Headers", "请求头")],
          ["transport", t("Transport options", "传输选项")],
          [
            "authentication_identities",
            t("Authentication identities", "认证身份"),
          ],
        ]) {
          for (const direction of ["send", "receive"]) {
            const enabled = !item.sharing?.some(
              (s) => s.class === kind && s.direction === direction && s.enabled,
            );
            const description = [
              title,
              direction === "send" ? t("Send", "发送") : t("Receive", "接收"),
              enabled ? t("Enable", "启用") : t("Disable", "禁用"),
            ].join(" · ");
            sharing.append(
              actions(
                node("span", description),
                action(
                  "trust",
                  { ...src, sharing: { class: kind, direction, enabled } },
                  item.origin + " · " + description,
                ),
              ),
            );
          }
        }
        card.append(sharing);
        if (item.direction !== "push")
          buttons.append(action("fetch", src, item.origin));
        if (item.direction !== "push")
          buttons.append(action("pull", src, item.origin));
        if (!item.uploads_paused)
          buttons.append(
            action(
              "invite",
              {
                ...src,
                grant: { name: "Reader", permission: "read", expiresAt: null },
              },
              item.origin +
                " · " +
                t("One-time QR · 10 min", "一次性二维码 · 10 分钟"),
            ),
          );
        buttons.append(action("detach", src, item.origin));
      }
      for (const delivery of item.deliveries) {
        const body = { ...src, commit_id: delivery.commit_id },
          controls = actions();
        if (
          writable &&
          delivery.status === "ready" &&
          !item.uploads_paused &&
          item.direction !== "pull"
        )
          controls.append(action("push", body, delivery.commit_id));
        if (writable && ["ready", "waiting", "held"].includes(delivery.status))
          controls.append(action("cancel", body, delivery.commit_id));
        card.append(
          node("code", delivery.commit_id + " · " + delivery.status),
          controls,
        );
      }
      list.append(card);
    }
  }
  panel
    .querySelector("h2")!
    .after(actions(button(t("Manage sync", "管理同步"), () => task(load))));
  return panel;
}
