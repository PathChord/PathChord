export {};
type Item = Record<string, string | number | boolean>;
type Prefs = {
  theme: string;
  language: string;
  login: boolean;
  selected: string;
  device: string;
};
type Model = {
  owner: "none" | "desktop" | "external";
  preferences: Prefs;
  profiles: { id: string; name: string }[];
  endpoint: string | null;
  source?: string;
  tray: boolean;
  connected?: boolean;
  ready?: boolean;
  paths?: number;
  sessions?: number;
  streams?: number;
  targets?: number;
  freshness?: string;
  listeners?: Rows;
  unavailable?: boolean;
  activation_available?: boolean;
  enabled?: boolean;
  effect_verified?: boolean;
  owner_scope?: string;
  restoration_state?: string;
  generation: number;
  reload?: string;
};
type Rows = { items: Item[]; more: boolean };
type Preview = {
  token: string;
  name: string;
  listeners: number;
  subscriptions: number;
  nodes: number;
  peers: { name: string; pin: string; next?: string; endpoints: string[] }[];
  yaml: string;
  revision: string;
};
declare global {
  interface Window {
    __TAURI__: {
      core: { invoke<T>(cmd: string, args: object): Promise<T> };
      event: {
        listen(
          name: string,
          f: (e: { payload: string }) => void,
        ): Promise<unknown>;
      };
    };
  }
}
const $ = <T extends HTMLElement = HTMLElement>(id: string) =>
  document.getElementById(id) as T;
const run = <T = void>(type: string, args: object = {}) =>
  window.__TAURI__.core.invoke<T>("desktop", { action: { type, ...args } });
const screen = $("screen"),
  dialog = $<HTMLDialogElement>("dialog"),
  title = document.querySelector("h1")!;
let model: Model | undefined,
  page = 0,
  zh = navigator.language.startsWith("zh"),
  epoch = 0,
  busy = false;
let draft: { yaml: string; revision: string } | undefined;
const t = (en: string, cn: string) => (zh ? cn : en);
const unknown = () => t("Unknown", "未知");
function node<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  text = "",
  cls = "",
) {
  const el = document.createElement(tag);
  el.textContent = text;
  el.className = cls;
  return el;
}
const p = (text: string) => node("p", text);
function group(cls: string, ...children: Node[]) {
  const el = node("div", "", cls);
  el.append(...children);
  return el;
}
function section(name: string, ...children: Node[]) {
  const el = node("section");
  el.append(node("h2", name), ...children);
  return el;
}
const actions = (...children: Node[]) => group("actions", ...children);
function button(text: string, fn: () => unknown, primary = false) {
  const b = node("button", text, primary ? "primary" : "");
  b.onclick = () => void Promise.resolve().then(fn).catch(error);
  return b;
}
function error(reason: unknown) {
  if (reason === "cancel") return;
  const messages: Record<string, string> = {
    storage: t("Cannot read or save private settings.", "无法访问私有设置。"),
    private: t(
      "The client directory must be private to your account.",
      "请限制客户端目录为仅当前账户可访问。",
    ),
    existing: t(
      "A service already exists. Refresh and attach.",
      "已有服务，请刷新并连接。",
    ),
    denied: t(
      "Access denied. Check local control permissions.",
      "访问被拒绝，请检查本地控制权限。",
    ),
    incompatible: t(
      "Incompatible service or endpoint. Check your local configuration.",
      "服务或端点不兼容，请检查本地配置。",
    ),
    configuration: t(
      "Cannot validate the selected configuration source.",
      "无法验证所选配置来源。",
    ),
    timeout: t(
      "Service timeout. Check the service before retrying.",
      "服务响应超时，重试前请检查服务状态。",
    ),
    conflict: t(
      "The configuration changed. Copy your draft before reloading.",
      "配置已改变，重新加载前请复制草稿。",
    ),
    binary: t(
      "Install the matching Ingress daemon and CLI alongside this application.",
      "请将匹配版本的 Ingress 和 CLI 与桌面应用一同安装。",
    ),
    pin: t(
      "Conflicting Egress fingerprint. Check the existing profile.",
      "Egress 指纹冲突，请核对现有配置。",
    ),
    external: t(
      "Use a self-contained profile with loopback listeners and no service settings.",
      "请使用独立配置，仅绑定回环地址且不含服务设置。",
    ),
    startup: t(
      "Startup failed. Check listener conflicts and profile validity.",
      "启动失败，请检查监听端口冲突和配置。",
    ),
    invalid: t(
      "The document failed validation. Your saved configuration is unchanged.",
      "校验失败，已保存配置保持不变。",
    ),
    stopFirst: t(
      "Stop the local service before changing profiles.",
      "切换配置前请停止本地服务。",
    ),
    profile: t("Create or select a profile first.", "请先创建或选择配置。"),
    login: t("Cannot update launch at login.", "无法更改登录启动项。"),
  };
  $("notice").textContent =
    messages[String(reason)] ??
    t(
      "Action failed. Refresh and check service status.",
      "操作失败，请刷新并检查服务状态。",
    );
}
function review(
  label: string,
  body: HTMLElement,
  confirm: string,
  fn: () => unknown,
) {
  $("title").textContent = label;
  $("body").replaceChildren(body);
  const ok = $<HTMLButtonElement>("confirm");
  ok.textContent = confirm;
  ok.disabled = false;
  ok.onclick = () => {
    dialog.close();
    void Promise.resolve().then(fn).catch(error);
  };
  $("cancel").textContent = t("Cancel", "取消");
  $("cancel").onclick = () => dialog.close();
  dialog.showModal();
  return ok;
}
async function perform(operation: string, args: object = {}, message = "") {
  if (busy) return;
  busy = true;
  epoch++;
  try {
    await run(operation, args);
    if (operation !== "quit") {
      await refresh();
      $("notice").textContent = message;
    }
  } catch (e) {
    if (operation === "start" || operation === "stop") await refresh();
    error(e);
  } finally {
    busy = false;
  }
}
const icons = [
  "M3 11 12 3l9 8v10h-6v-7H9v7H3z",
  "M5 3h10l4 4v14H5zM9 11h6M9 15h6",
  "M8 5h9a3 3 0 0 1 0 6H7a4 4 0 0 0 0 8h9M4 5h.1M20 19h.1",
  "M4 5h6v6H4zM14 14h6v6h-6zM10 8h7v6M4 19l4-4",
  "M4 20V9m6 11V4m6 16v-7m5 7V7",
  "M3 7h7m4 0h7M3 17h13m4 0h1M10 4h4v6h-4zM16 14h4v6h-4z",
];
function navigate(next: number) {
  if (
    draft &&
    !confirm(t("Discard your unsaved rule changes?", "放弃未保存的规则修改？"))
  )
    return;
  draft = undefined;
  page = next;
  void refresh().then(() => title.focus());
}
function style() {
  const prefs = model?.preferences;
  zh =
    prefs?.language === "zh" ||
    (prefs?.language !== "en" && navigator.language.startsWith("zh"));
  document.documentElement.lang = zh ? "zh-CN" : "en";
  document.documentElement.dataset.mode =
    prefs?.theme === "auto"
      ? matchMedia("(prefers-color-scheme: dark)").matches
        ? "dark"
        : "light"
      : prefs?.theme;
  const names = zh
    ? ["概览", "配置", "节点", "路由", "流量", "设置"]
    : ["Overview", "Profiles", "Nodes", "Routes", "Traffic", "Settings"];
  document.querySelector("nav")!.replaceChildren(
    ...names.map((name, i) => {
      const b = button(name, () => navigate(i));
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 24 24");
      svg.setAttribute("aria-hidden", "true");
      const path = document.createElementNS(svg.namespaceURI, "path");
      path.setAttribute("d", icons[i]);
      svg.append(path);
      b.prepend(svg);
      if (i === page) b.setAttribute("aria-current", "page");
      return b;
    }),
  );
  title.textContent = names[page];
  $("quit").textContent = t("Quit", "退出");
  $("refresh").textContent = t("Refresh", "刷新");
  $("owner").textContent =
    model?.owner === "desktop"
      ? t("Local Ingress", "本地 Ingress")
      : model?.owner === "external"
        ? t("Independent service", "独立服务")
        : t("Desktop", "桌面客户端");
}
const active = () => model?.owner === "desktop";
function listener() {
  return model?.listeners?.items.find(
    (l) =>
      l.state === "available" &&
      l.freshness === "fresh" &&
      l.bind &&
      ["http", "mixed", "socks5", "socks"].includes(String(l.kind)),
  );
}
async function copy(value: string) {
  try {
    await navigator.clipboard.writeText(value);
    $("notice").textContent = t("Copied", "已复制");
  } catch {
    review(
      t("Select and copy", "请选择并复制"),
      node("code", value),
      t("Done", "完成"),
      () => {},
    );
  }
}
function toggle() {
  if (!model) return;
  if (active())
    review(
      t("Stop local Ingress?", "停止本地 Ingress？"),
      p(t("Current connections will close.", "现有连接将断开。")),
      t("Stop", "停止"),
      () => perform("stop"),
    );
  else if (model.owner === "external") void perform("detach");
  else if (model.endpoint) void perform("attach");
  else if (!model.preferences.selected) void preview("setup").catch(error);
  else void perform("start");
}
function overview(m: Model) {
  const found = m.owner === "none" && m.endpoint;
  const hero = node("section", "", "hero");
  const text = m.unavailable
    ? unknown()
    : found
      ? t("Service detected", "发现独立服务")
      : m.owner === "none"
        ? t("Local service stopped", "本地服务未启动")
        : m.ready === true
          ? t("Local listeners ready", "本地监听已就绪")
          : m.ready === false
            ? t("Listeners not ready", "监听尚未就绪")
            : unknown();
  const label = active()
    ? t("Stop local service", "停止本地服务")
    : found
      ? t("Attach read-only", "只读连接")
      : m.owner === "external"
        ? t("Detach", "断开管理连接")
        : m.preferences.selected
          ? t("Start local service", "启动本地服务")
          : t("Set up direct profile", "创建直连配置");
  const description =
    m.owner === "external"
      ? t(
          "Closing this window leaves the independent service running.",
          "关闭窗口后，独立服务会继续运行。",
        )
      : found
        ? t(
            "Review the endpoint and selected configuration below before attaching.",
            "连接前请核对下方端点和所选配置来源。",
          )
        : m.effect_verified && m.enabled
          ? t(
              "System proxy verified for the interactive user.",
              "已核验当前用户系统代理。",
            )
          : t(
              "Explicit proxy · configure individual apps with a listener address.",
              "显式代理 · 在应用中填写监听地址。",
            );
  hero.append(
    node(
      "small",
      m.owner === "external" || found
        ? t("Independent Ingress", "独立 Ingress")
        : (m.profiles.find((x) => x.id === m.preferences.selected)?.name ??
            "Ingress"),
    ),
    node("h2", text),
    p(description),
    actions(button(label, toggle, true)),
  );
  const art = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  art.setAttribute("viewBox", "0 0 420 220");
  art.setAttribute("aria-hidden", "true");
  for (let i = 0; i < 15; i++) {
    const wave = document.createElementNS(art.namespaceURI, "path");
    wave.setAttribute(
      "d",
      `M-5 ${160 + i * 3} C150 ${210 - i * 3} 205 ${-100 + i * 11} 430 ${78 + i * 9}`,
    );
    wave.setAttribute("stroke", "#80e5cf");
    wave.setAttribute("opacity", ".34");
    wave.setAttribute("fill", "none");
    art.append(wave);
  }
  hero.prepend(art);
  screen.append(hero);
  if (found)
    screen.append(
      section(
        t("Independent Ingress", "独立 Ingress"),
        node("code", m.endpoint!),
        p(t("Selected configuration", "所选配置") + " · " + m.source),
      ),
    );
  if (m.owner === "none") return;
  const l = listener();
  const metric = (label: string, value: unknown, info: string) => {
    const card = node("section");
    card.append(
      node("small", label),
      node("strong", String(value ?? "—")),
      p(info),
    );
    return card;
  };
  const address = metric(
    t("Local listener", "本地监听"),
    l?.bind,
    String(l?.kind ?? unknown()),
  );
  if (l)
    address.append(
      button(t("Copy address", "复制地址"), () => copy(String(l.bind))),
    );
  const proxy = metric(
    t("System proxy", "系统代理"),
    m.owner_scope === "unsupported"
      ? t("Manual", "手动配置")
      : m.enabled && m.effect_verified
        ? t("Enabled", "已启用")
        : m.enabled === false
          ? t("Off", "未启用")
          : unknown(),
    m.owner_scope === "unsupported"
      ? t("Copy a listener address", "复制监听地址使用")
      : String(m.owner_scope ?? unknown()),
  );
  if (
    active() &&
    l &&
    (m.activation_available || (m.enabled && m.effect_verified))
  )
    proxy.append(
      button(m.enabled ? t("Restore", "恢复设置") : t("Enable", "启用"), () =>
        review(
          t("Change system proxy", "更改系统代理"),
          p(t("Current Windows user", "当前 Windows 用户") + " · " + l.bind),
          t("Confirm", "确认"),
          () =>
            perform("proxy", {
              id: l.id,
              generation: m.generation,
              enabled: !m.enabled,
            }),
        ),
      ),
    );
  const path = metric(
    t("Ready Paths", "就绪路径"),
    m.paths,
    m.connected === true
      ? t("Egress available", "Egress 可用")
      : m.connected === false
        ? t("No live Egress Path", "暂无可用 Egress 路径")
        : unknown(),
  );
  screen.append(group("grid", address, proxy, path));
  if (m.freshness !== "fresh")
    screen.append(
      p(
        t(
          "Current observations unavailable. Retry refresh.",
          "暂无最新观测数据，请刷新。",
        ),
      ),
    );
  if (m.restoration_state === "failed")
    screen.append(
      node(
        "div",
        t(
          "Proxy restoration failed. Check the original account.",
          "代理恢复失败，请检查原账户。",
        ),
        "warning",
      ),
    );
  screen.append(
    section(
      t("Connection evidence", "连接依据"),
      p(
        t(
          "A ready Path does not identify the route taken by any particular app.",
          "路径就绪不能说明具体应用实际采用的路由。",
        ),
      ),
      p(
        "Session · " +
          (m.sessions ?? "—") +
          "   /   Stream · " +
          (m.streams ?? "—"),
      ),
      node("code", m.endpoint ?? ""),
    ),
  );
}
async function preview(type: string, args: object = {}) {
  const v = await run<Preview>(type, args);
  const body = group(
    "stack",
    p(v.name),
    p(
      t("Listeners / providers / nodes", "监听 / 订阅 / 节点") +
        " · " +
        [v.listeners, v.subscriptions, v.nodes].join(" / "),
    ),
  );
  for (const peer of v.peers) {
    body.append(
      node("strong", peer.name),
      p(peer.endpoints.join(" · ")),
      node("code", peer.pin),
    );
    if (peer.next) body.append(node("code", peer.next));
  }
  const card = type === "card";
  if (card)
    body.append(
      p(
        t(
          "This creates a separate profile routing traffic through the selected Egress. DNS stays local.",
          "将创建独立配置并通过所选 Egress 转发，DNS 保持本地解析。",
        ),
      ),
    );
  const label = node(
    "label",
    v.peers.length
      ? t(
          "I independently verified the server IDs and full fingerprints.",
          "我已通过可信渠道核对服务器 ID 和完整指纹。",
        )
      : t("I trust this configuration source.", "我信任此配置来源。"),
  );
  const check = node("input");
  check.type = "checkbox";
  label.prepend(check);
  body.append(label);
  const ok = review(
    t("Review before saving", "保存前核对"),
    body,
    t("Save and select", "保存并选用"),
    () => perform("save", { token: v.token }),
  );
  ok.disabled = true;
  check.onchange = () => {
    ok.disabled = !check.checked;
  };
}
async function identity() {
  const data = await run<{ request: string; matrix: boolean[][] }>("identity");
  const canvas = node("canvas"),
    side = data.matrix.length;
  canvas.width = canvas.height = (side + 8) * 6;
  const c = canvas.getContext("2d")!;
  c.fillStyle = "white";
  c.fillRect(0, 0, canvas.width, canvas.height);
  c.fillStyle = "black";
  data.matrix.forEach((row, y) =>
    row.forEach((dark, x) => {
      if (dark) c.fillRect((x + 4) * 6, (y + 4) * 6, 6, 6);
    }),
  );
  review(
    t("Public device request", "公开设备登记请求"),
    group(
      "stack",
      p(
        t(
          "Show this to your Egress administrator and verify the fingerprint independently.",
          "请出示给 Egress 管理员，并独立核对完整指纹。",
        ),
      ),
      canvas,
      node("code", data.request),
    ),
    t("Copy request", "复制请求"),
    () => copy(data.request),
  );
}
function profiles(m: Model) {
  const locked = m.owner !== "none";
  const rows = m.profiles.map((x) => {
    const current = x.id === m.preferences.selected;
    const select = button(
      current ? t("Selected", "已选用") : t("Select", "选用"),
      () => perform("select", { id: x.id }),
    );
    select.disabled = locked || current;
    return group("line", node("strong", x.name), select);
  });
  screen.append(
    section(
      t("Private profiles", "本机配置"),
      ...rows,
      locked
        ? p(
            t(
              "Stop or detach before switching profiles.",
              "切换前请停止服务或断开管理连接。",
            ),
          )
        : actions(
            button(t("Set up direct", "创建直连配置"), () => preview("setup")),
            button(
              t("Import YAML or card", "导入 YAML 或连接卡"),
              () => preview("import"),
              true,
            ),
          ),
    ),
  );
  if (m.owner === "external") return;
  const card = button(t("Paste connection card", "粘贴连接卡"), () => {
    const field = node("textarea");
    field.setAttribute("aria-label", "JSON");
    review(
      t("Egress connection card", "Egress 连接卡"),
      field,
      t("Review", "核对"),
      () => preview("card", { text: field.value }),
    );
  });
  card.disabled = locked;
  const scan = button(t("Read QR image", "读取二维码图片"), () => {
    const field = node("input");
    field.type = "file";
    field.accept = "image/png,image/jpeg";
    field.onchange = () => {
      const file = field.files?.[0];
      if (!file) return;
      void (async () => {
        if (file.size > 8 * 1024 * 1024) throw "invalid";
        const bitmap = await createImageBitmap(file);
        try {
          const detector = new (
            window as unknown as {
              BarcodeDetector: new (opts: object) => {
                detect(image: ImageBitmap): Promise<{ rawValue: string }[]>;
              };
            }
          ).BarcodeDetector({ formats: ["qr_code"] });
          const matches = await detector.detect(bitmap);
          if (matches.length !== 1) throw "invalid";
          await preview("card", { text: matches[0].rawValue });
        } finally {
          bitmap.close();
        }
      })().catch(error);
    };
    field.click();
  });
  scan.disabled = locked || !("BarcodeDetector" in window);
  if (!("BarcodeDetector" in window))
    scan.title = t(
      "Use the JSON file or paste a card on this WebView.",
      "当前 WebView 请使用 JSON 文件或粘贴连接卡。",
    );
  screen.append(
    section(
      t("Device enrollment", "设备登记"),
      node("code", m.preferences.device),
      p(
        t(
          "Your key stays on this device. Registration requires approval on Egress.",
          "私钥仅保留在本机，登记需要在 Egress 上批准。",
        ),
      ),
      actions(
        button(t("Show request QR", "显示登记二维码"), identity),
        card,
        scan,
      ),
    ),
  );
}
async function resources(m: Model, seq: number, kind: string, name: string) {
  const panel = section(name, p(t("Loading…", "加载中…")));
  screen.append(panel);
  try {
    const list = await run<Rows>("inventory", { kind });
    if (seq !== epoch) return;
    panel.lastChild?.remove();
    if (!list.items.length) panel.append(p(t("No records", "暂无记录")));
    for (const item of list.items) {
      const row = group(
        "line",
        node(
          "code",
          String(
            item.name ?? item.egress_id ?? item.id ?? item.connection_id ?? "—",
          ),
        ),
      );
      if (kind === "sessions" || kind === "connections") {
        const bytes = (v: unknown) =>
          typeof v === "number"
            ? new Intl.NumberFormat().format(v) + " B"
            : "—";
        row.append(
          p(
            "↑ " +
              bytes(item.bytes_sent) +
              " · ↓ " +
              bytes(item.bytes_received),
          ),
        );
      }
      if (kind === "connections")
        row.append(
          p(
            item.session_id
              ? "Session " + item.session_id
              : t("Route unknown", "实际路由未知"),
          ),
        );
      if (kind === "sessions")
        row.append(
          p(
            t("Ready Paths", "就绪路径") +
              " · " +
              (item.freshness === "fresh" ? item.ready_paths : "—"),
          ),
        );
      row.append(
        p(
          [
            item.protocol,
            item.state ?? item["observed.state"],
            item["observed.diagnostic.code"],
            item.freshness,
          ]
            .filter(Boolean)
            .join(" · ") || unknown(),
        ),
      );
      if (kind === "subscriptions" && m.owner === "desktop")
        row.append(
          button(t("Refresh provider", "刷新订阅"), () =>
            perform("refresh", {
              id: item.id,
              revision: item.revision,
              generation: m.generation,
            }),
          ),
        );
      panel.append(row);
    }
    if (list.more)
      panel.append(
        p(
          t(
            "First page only. Inspect full inventory in Console.",
            "仅显示第一页。完整列表可在控制台查看。",
          ),
        ),
      );
  } catch {
    panel.lastChild!.textContent = t(
      "Unavailable · retry refresh",
      "不可用 · 请刷新重试",
    );
  }
}
async function rules(m: Model, seq: number) {
  if (m.owner === "external") {
    screen.append(
      p(
        t(
          "This service is managed independently. Edit rules in its Console.",
          "独立服务的规则请在对应控制台中编辑。",
        ),
      ),
    );
    return;
  }
  const data = await run<Preview>("rules");
  if (seq !== epoch) return;
  const editor = node("textarea");
  editor.spellcheck = false;
  editor.rows = 14;
  editor.setAttribute("aria-label", t("Routing rules YAML", "路由规则 YAML"));
  editor.value = draft?.yaml ?? data.yaml;
  const revision = draft?.revision ?? data.revision;
  const save = button(
    t("Validate and save", "校验并保存"),
    async () => {
      await run("saveRules", { revision, yaml: editor.value });
      draft = undefined;
      await refresh();
      $("notice").textContent = t(
        "Saved. Check the reload result before relying on the new route.",
        "已保存，请查看重载结果以确认路由生效。",
      );
    },
    true,
  );
  save.disabled = !draft;
  editor.oninput = () => {
    draft = { yaml: editor.value, revision };
    save.disabled = false;
  };
  screen.append(
    section(
      t("Profile rules", "配置路由"),
      p(
        t(
          "Only EgressRule, ProxyRule and FallbackPolicy documents.",
          "仅编辑 EgressRule、ProxyRule 和 FallbackPolicy。",
        ),
      ),
      editor,
      actions(
        save,
        button(t("Discard and reload", "放弃并重载"), () => navigate(page)),
      ),
      p(t("Reload", "重载状态") + " · " + (m.reload ?? "—")),
    ),
  );
  if (revision !== data.revision) error("conflict");
}
function settings(m: Model) {
  function choice(
    name: string,
    values: string[],
    labels: string[],
    current: string,
  ) {
    const label = node("label", name),
      field = node("select");
    values.forEach((v, i) =>
      field.add(new Option(labels[i], v, false, current === v)),
    );
    label.append(field);
    return { label, field };
  }
  const prefs = m.preferences,
    language = choice(
      t("Language", "语言"),
      ["auto", "en", "zh"],
      [t("System", "跟随系统"), "English", "简体中文"],
      prefs.language,
    );
  const theme = choice(
    t("Appearance", "外观"),
    ["auto", "light", "dark"],
    zh ? ["跟随系统", "浅色", "深色"] : ["System", "Light", "Dark"],
    prefs.theme,
  );
  const login = node("input");
  login.type = "checkbox";
  login.checked = prefs.login;
  const auto = node(
    "label",
    t("Open desktop client at sign-in", "登录时打开桌面客户端"),
  );
  auto.prepend(login);
  screen.append(
    section(
      t("Preferences", "偏好设置"),
      language.label,
      theme.label,
      auto,
      actions(
        button(
          t("Save", "保存"),
          () =>
            perform("preferences", {
              language: language.field.value,
              theme: theme.field.value,
              login: login.checked,
            }),
          true,
        ),
      ),
    ),
  );
  if (m.tray)
    screen.append(button(t("Hide in tray", "隐藏到托盘"), () => run("hide")));
}
async function refresh() {
  const seq = ++epoch;
  try {
    const next = await run<Model>("status");
    if (epoch !== seq) return;
    model = next;
    style();
    $("notice").textContent = "";
    screen.replaceChildren();
    if (page === 0) overview(next);
    else if (page === 1) profiles(next);
    else if (page === 5) settings(next);
    else if (page === 3) await rules(next, seq);
    else if (next.owner === "none" || next.unavailable)
      screen.append(
        section(
          t("Service unavailable", "服务不可用"),
          button(t("Open overview", "打开概览"), () => navigate(0)),
        ),
      );
    else if (page === 2) {
      await resources(next, seq, "nodes", t("Transit nodes", "中转节点"));
      if (seq === epoch)
        await resources(next, seq, "subscriptions", t("Subscriptions", "订阅"));
    } else {
      screen.append(
        section(
          t("Active traffic", "当前流量"),
          p(
            "Stream · " +
              (next.streams ?? "—") +
              " / " +
              t("Targets", "目标连接") +
              " · " +
              (next.targets ?? "—"),
          ),
        ),
      );
      await resources(
        next,
        seq,
        "sessions",
        t("Egress Sessions", "Egress 会话"),
      );
      if (seq === epoch)
        await resources(next, seq, "connections", t("Connections", "连接"));
    }
  } catch (e) {
    if (seq === epoch) {
      if (page === 0) {
        screen.replaceChildren();
        model = undefined;
      }
      error(e);
    }
  }
}
function quit() {
  const warning = active()
    ? t(
        "Stop the local Ingress and close its connections?",
        "停止本地 Ingress 并关闭连接？",
      )
    : model?.owner === "external"
      ? t(
          "The independent service will continue running.",
          "独立服务将继续运行。",
        )
      : t("Quit PathChord?", "退出 PathChord？");
  review(
    t("Quit", "退出"),
    p(
      warning +
        (draft
          ? t(" Unsaved changes will be lost.", " 未保存的更改会丢失。")
          : ""),
    ),
    t("Quit", "退出"),
    () => perform("quit"),
  );
}
$("quit").onclick = quit;
$("refresh").onclick = () => void refresh();
style();
void window.__TAURI__.event.listen("tray", ({ payload }) => {
  if (dialog.open) return;
  if (payload === "quit") quit();
  if (payload === "toggle") toggle();
  if (payload === "copy") {
    const item = listener();
    if (item) void copy(String(item.bind));
    else error("missing");
  }
});
void refresh();
setInterval(() => {
  if (
    !busy &&
    !dialog.open &&
    !document.hidden &&
    page === 0 &&
    !screen.contains(document.activeElement)
  )
    void refresh();
}, 5000);
