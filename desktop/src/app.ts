import {syncSection} from "./sync.js";
import { editProfile,resourceName,idProblem,nameProblem,validResourceId } from "./editor.js";
export { node, group, actions, button, section, t, run, review, showDialog, errorText };
export type { Preview };
export function platform() {
  return model?.platform;
}
type Item = Record<string, string | number | boolean>;
type Prefs = {
  mcp?: boolean;
  links?: { mode: string; primary: string; secondary: string };
  theme: string;
  language: string;
  login: boolean;
  device: string;
};
type Access = {scopes: string[]; review: string[]};
type Management = {
  scopes: string[];
  local?: Access;
  reviews: {id:string; request:{client:string;operation:string;target:string;description:unknown;expires:number}}[];
  pending?: {id:string;client:string;deadline:number};
  conflict:boolean;
};
type Model = {
  demo?:boolean;
  displayNames?: Record<string,string>;
  management?: Management;
  mcpConfig?: object;
  directory?: string;
  mcpCertificateAvailable?: boolean;
  customDirectory?: boolean;
  remoteMcp?: {
    certificateUntil?: number;
    lastSeen?: Record<string,number>;
    running: boolean;
    url: string;
    loopbackReadOnly: boolean;
    clients: {id: string; write: boolean; access?:Access}[];
  };
  interfaces?: string[];
  linkMode?: string;
  platform?: string;
  networkAdmin?: boolean;
  hasTun?: boolean;
  captureRevision?: string;
  capture?: string;
  payload?: { up: number; down: number };
  uptime?: number;
  owner: "none" | "desktop" | "external";
  preferences: Prefs;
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
type Invitation = {
  origin: string;
  device: string;
  fingerprint: string;
  state:
    | "issued"
    | "pending"
    | "approved"
    | "rejected"
    | "expired"
    | "cancelled";
  expiresAtMs?: number;
};
type Preview = {
  card?: boolean;
  running?: boolean;
  invitation?: Invitation;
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
let editing = false;
let editorDirty: (()=>boolean) | undefined;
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
  $("notice").textContent = errorText(reason);
}
function errorText(reason: unknown) {
  const messages: Record<string, string> = {
    captureLink: t(
      "Choose a physical interface with an active address.",
      "请选择有可用地址的物理网卡。",
    ),
    networkAdmin: t(
      "Use the installed Ingress package on a systemd host with network authorization.",
      "需要在 systemd 主机上安装 Ingress 软件包并获得网络授权。",
    ),
    probePolicy: t(
      "Set a probe target in Configuration → Advanced settings → Node probes first.",
      "请先在配置 → 高级设置 → 节点探测中设置探测目标。",
    ),
    directoryChanged: t(
      "The directory or service state changed. Choose the directory again and review it.",
      "目录内容或服务状态已改变。请重新选择目录并核对。",
    ),
    sameDirectory: t("This directory is already open.", "当前已使用此目录。"),
    nestedDirectory: t("Select a separate directory outside the current one.", "请选择与当前目录互不嵌套的独立目录。"),
    notEmpty: t("Choose an empty folder or a PathChord desktop directory.", "请选择空目录或已有的 PathChord 桌面端目录。"),
    displayName: t(
      "Enter a name up to 256 UTF-8 bytes without control characters.",
      "请填写显示名称，不能包含控制字符，长度不超过 256 个 UTF-8 字节。",
    ),
    privateField: t(
      "Replace protected fields before renaming or redirecting this resource.",
      "重命名或更改目标前，请替换该资源的受保护字段。",
    ),
    restored: t(
      "Apply failed. Previous configuration restored. Check listener ports.",
      "应用失败，已恢复原配置。请检查监听端口。",
    ),
    recovery: t(
      "Recovery incomplete. Check settings and service status.",
      "恢复未完成，请核对配置和服务状态。",
    ),
    exchange: t(
      "Submission could not be confirmed. Check with the administrator before requesting a new invitation.",
      "无法确认提交结果。请先向管理员核实，再索取新邀请。",
    ),
    expired: t(
      "The invitation expired. Ask for a new one.",
      "邀请已过期，请向管理员索取新邀请。",
    ),
    pending: t(
      "The request is pending. Check approval before saving.",
      "申请待审批，请先查询审批结果再保存。",
    ),
    identity: t(
      "Cannot verify the local identity. Restore the original key and import again.",
      "无法核验本机身份。请恢复原密钥后重新导入。",
    ),
    noQr: t(
      "No readable QR code. Crop the screenshot around one complete code.",
      "未识别到二维码。请截取一个完整的二维码后重试。",
    ),
    multipleQr: t("Show only one QR code.", "请只保留一个二维码。"),
    qrImage: t(
      "Use a PNG or JPEG up to 8 MiB. Crop large screenshots before pasting.",
      "请使用不超过 8 MiB 的 PNG 或 JPEG 图片。大幅截图请先裁剪。",
    ),
    camera: t(
      "Cannot scan with this camera. Paste a screenshot or open a QR image.",
      "相机不可用。请粘贴截图或打开二维码图片。",
    ),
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
      "Conflicting Egress fingerprint. Check the existing Egress.",
      "Egress 指纹冲突，请核对现有配置。",
    ),
    external: t(
      "Use a self-contained YAML file with loopback listeners and no service settings.",
      "请使用独立配置，仅绑定回环地址且不含服务设置。",
    ),
    startup: t(
      "Startup failed. Check listener conflicts and settings.",
      "启动失败，请检查监听端口冲突和配置。",
    ),
    export: t("Choose a new file in a writable directory.", "请选择可写目录中的新文件。"),
    mcpTls: t("Check the certificate IP, expiry and matching PKCS#8 key. Existing files are never replaced automatically.", "请检查证书覆盖的 IP、有效期及配套的 PKCS#8 私钥。已有文件不会自动替换。"),
    geoUrl: t("Use a public HTTPS link without login details or fragments.", "请使用公开的 HTTPS 直链，不要包含登录信息或片段标识。"),
    geoDownload: t("Download failed. Try another source or a local file.", "下载失败，请切换下载源或选择本地文件。"),
    geoSize: t("The database exceeds 64 MiB.", "数据库超过 64 MiB。"),
    geoInvalid: t("Invalid database. Check the GeoSite or GeoIP file type and use an uncompressed .dat file.", "数据库无效，请确认 GeoSite 或 GeoIP 类型，并使用未压缩的 .dat 文件。"),
    invalid: t(
      "The document failed validation. Your saved configuration is unchanged.",
      "校验失败，已保存配置保持不变。",
    ),
    stopFirst: t(
      "Stop the local service before continuing.",
      "请先停止本地服务。",
    ),
    duplicate: t("This Egress already exists. Edit its addresses instead.", "Egress 已存在，请编辑其地址。"),
    login: t("Cannot update launch at login.", "无法更改登录启动项。"),
  };
  return (
    messages[String(reason)] ??
    t(
      "Action failed. Refresh and check service status.",
      "操作失败，请刷新并检查服务状态。",
    )
  );
}
function review(
  label: string,
  body: HTMLElement,
  confirm: string,
  fn: () => unknown,
) {
  const ok = showDialog(label, body, confirm);
  ok.onclick = () => {
    dialog.oncancel = null;
    dialog.close();
    void Promise.resolve().then(fn).catch(error);
  };
  return ok;
}
function showDialog(label: string, body: HTMLElement, confirm: string) {
  dialog.oncancel = null;
  $("title").textContent = label;
  $("body").replaceChildren(body);
  const ok = $<HTMLButtonElement>("confirm");
  ok.textContent = confirm;
  ok.disabled = false;
  ok.onclick = null;
  $("cancel").hidden = false;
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
    if (operation === "switchDirectory") {
      recentMcpAddress=undefined;
      rates = [];
      previous = undefined;
      editorDirty = undefined;
    }
    if (operation !== "quit") {
      await refresh();
      $("notice").textContent = message;
    }
  } catch (e) {
    if (
      operation === "start" ||
      operation === "startCapture" ||
      operation === "switchDirectory" ||
      operation === "stop"
    )
      await refresh();
    error(operation === "switchDirectory" && e === "conflict" ? "directoryChanged" : e);
  } finally {
    busy = false;
  }
}
const icons = [
  "M3 11 12 3l9 8v10h-6v-7H9v7H3z",
  "M3 4h18v6H3zM3 14h18v6H3zM6 7h2M6 17h2",
  "M8 5h9a3 3 0 0 1 0 6H7a4 4 0 0 0 0 8h9M4 5h.1M20 19h.1",
  "M4 5h6v6H4zM14 14h6v6h-6zM10 8h7v6M4 19l4-4",
  "M4 20V9m6 11V4m6 16v-7m5 7V7",
  "M3 7h7m4 0h7M3 17h13m4 0h1M10 4h4v6h-4zM16 14h4v6h-4z",
  "M4 4h16v16H4zM8 9h8M8 13h8M8 17h4",
  "M3 5h7l2 3h9v12H3zM3 10h18",
];
// A plugin can override window.confirm with an async function. Only a
// synchronous, explicit acceptance may authorize a destructive edit.
export function confirmAction(message: string): boolean {
  try {
    const answer: unknown = window.confirm(message);
    if (answer instanceof Promise) void answer.catch(error);
    return answer === true;
  } catch (reason) {
    error(reason);
    return false;
  }
}

function navigate(next: number) {
  if (
    editing &&
    (editorDirty?.() ?? true) &&
    !confirmAction(t("Discard edits?", "放弃配置修改？"))
  )
    return;
  if (![0, 4].includes(next)) {
    previous = undefined;
    rates = [];
  }
  editing = false;
  editorDirty = undefined;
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
    ? ["概览", "Egress", "节点", "路由", "流量", "设置", "订阅", "配置"]
    : ["Overview", "Egress", "Nodes", "Routes", "Traffic", "Settings", "Subscriptions", "Configuration"];
  document.querySelector("nav")!.replaceChildren(
    ...[0, 7, 1, 6, 2, 3, 4, 5].map((i) => {
      const name = names[i];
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
function chooseGrant(
  m: Management,
  local: boolean,
  submit: (access: Access) => unknown,
) {
  const current = local ? m.local : undefined;
  const form = group(
    "permissions",
    p(
      local
        ? t(
            "Applies to all processes under your account. Disabling MCP or restarting resets permissions.",
            "授权适用于当前账户的所有进程，禁用 MCP 或重启后重置。",
          )
        : t("Choose permissions for this pre-shared key.", "请选择此预共享密钥的权限。"),
    ),
  );
  const sections = [
    [
      t("Status and diagnostics", "状态与诊断"),
      ["status", "metrics", "logs", "diagnostics"],
    ],
    [
      t("Network and routing", "网络与路由"),
      [
        "listeners",
        "nodes",
        "subscriptions",
        "routing",
        "dns",
        "geodata",
        "enrollment",
      ],
    ],
    [
      t("Service and settings", "服务与配置"),
      ["service", "system-proxy", "config"],
    ],
  ] as const;
  const labels: Record<string, string> = {
    "status:read": t("Service status", "查看服务状态"),
    "metrics:read": t("View metrics", "查看运行指标"),
    "logs:read": t("View logs", "查看日志"),
    "diagnostics:run": t("Run diagnostics", "运行诊断"),
    "listeners:write": t("Edit listeners", "编辑监听器"),
    "nodes:read": t("View nodes", "查看节点"),
    "nodes:write": t("Manage nodes", "管理节点"),
    "subscriptions:read": t("View subscriptions", "查看订阅"),
    "subscriptions:write": t("Manage subscriptions", "管理订阅"),
    "routing:read": t("View routes", "查看路由"),
    "routing:write": t("Edit routes", "编辑路由"),
    "dns:read": t("View DNS", "查看 DNS"),
    "dns:write": t("Edit DNS", "编辑 DNS"),
    "geodata:read": t("View geodata", "查看地理数据"),
    "geodata:write": t("Update geodata", "更新地理数据"),
    "enrollment:read": t("View enrollment", "查看登记信息"),
    "enrollment:write": t("Manage enrollment", "管理设备登记"),
    "service:control": t("Control Ingress", "控制 Ingress 服务"),
    "system-proxy:write": t("Change system proxy", "修改系统代理"),
    "config:read": t("View settings", "查看配置"),
    "config:apply": t("Apply changes", "应用配置"),
    "config:rollback": t("Roll back changes", "回滚配置"),
  };
  const modes = new Map<string, string>();
  const groups = sections.map(([title]) =>
    group("grant-group", node("h3", title)),
  );
  for (const scope of m.scopes) {
    const mode =
      scope === "status:read"
        ? "allow"
        : current?.review.includes(scope)
          ? "review"
          : current?.scopes.includes(scope)
            ? "allow"
            : "off";
    modes.set(scope, mode);
    const name = labels[scope] ?? scope;
    const caption = group(
      "grant-name",
      node("strong", name),
      node("small", scope),
    );
    const row = group("grant-row", caption);
    const index = sections.findIndex(([, families]) =>
      families.some((f) => scope.startsWith(f + ":")),
    );
    groups[index < 0 ? 2 : index].append(row);
    if (scope === "status:read") {
      row.append(node("small", t("Always allowed", "始终允许"), "mandatory"));
    } else if (/:(write|control|apply|rollback)$/.test(scope)) {
      const choices = group("grant-options");
      choices.setAttribute("role", "radiogroup");
      choices.setAttribute("aria-label", name + " · " + scope);
      for (const [value, text] of [
        ["off", t("Deny", "拒绝")],
        ["review", t("Ask first", "执行前确认")],
        ["allow", t("Allow", "允许")],
      ]) {
        const input = node("input");
        input.type = "radio";
        input.name = scope;
        input.value = value;
        input.checked = mode === value;
        input.onchange = () => modes.set(scope, value);
        const option = node("label");
        option.append(input, node("span", text));
        choices.append(option);
      }
      row.append(choices);
    } else {
      const toggle = node("input");
      toggle.type = "checkbox";
      toggle.setAttribute("role", "switch");
      toggle.setAttribute("aria-label", name + " · " + scope);
      toggle.checked = mode === "allow";
      toggle.onchange = () =>
        modes.set(scope, toggle.checked ? "allow" : "off");
      const label = node("label");
      label.className = "grant-toggle";
      label.append(caption, toggle);
      row.replaceChildren(label);
    }
  }
  form.append(...groups.filter((g) => g.childElementCount > 1));
  review(t("Client permissions", "客户端权限"), form, t("Apply", "应用"), () =>
    submit({
      scopes: m.scopes.filter((s) => modes.get(s) !== "off"),
      review: m.scopes.filter((s) => modes.get(s) === "review"),
    }),
  );
}

async function auditHistory() {
  const { events } = await run<{
    events: {
      time: number | null;
      client: string | null;
      action: string | null;
      outcome: string | null;
    }[];
  }>("mcpEvents");
  const list = group("audit-list");
  if (!events.length) {
    list.append(
      group(
        "audit-empty",
        node("strong", t("No audit records yet", "暂无审计记录")),
        p(
          t(
            "Recorded MCP actions will appear here.",
            "MCP 操作产生审计记录后，可在这里查看。",
          ),
        ),
      ),
    );
  }
  const outcomes = new Map([
    ["ok", t("Succeeded", "成功")],
    ["denied", t("Denied", "已拒绝")],
    ["failed", t("Failed", "失败")],
    ["authorized", t("Authorized", "已授权")],
    ["executing", t("Executing", "执行中")],
    ["confirmed", t("Confirmed", "已确认")],
    ["rolled_back", t("Rolled back", "已回滚")],
  ]);
  for (const event of events) {
    const date = event.time === null ? undefined : new Date(event.time * 1000);
    list.append(
      group(
        "audit-entry",
        group(
          "line",
          node("strong", event.action ?? unknown()),
          node(
            "span",
            outcomes.get(event.outcome ?? "") ?? event.outcome ?? unknown(),
          ),
        ),
        node(
          "small",
          date && Number.isFinite(date.getTime())
            ? date.toLocaleString()
            : unknown(),
        ),
        p(t("Client", "客户端") + " · " + (event.client ?? unknown())),
      ),
    );
  }
  review(t("Audit history", "审计记录"), list, t("Close", "关闭"), () => {});
  $("cancel").hidden = true;
}

function managementSettings(m: Management) {
  const panel = section(
    t("MCP approvals and recovery", "MCP 审批与恢复"),
    actions(
      button(t("Refresh requests", "刷新请求"), () => refresh()),
      button(t("Audit history", "审计记录"), auditHistory),
    ),
  );
  if (m.conflict)
    panel.append(
      p(
        t(
          "Recovery needs attention. Check settings before retrying.",
          "恢复遇到冲突，请先检查配置再重试。",
        ),
      ),
    );
  if (m.pending)
    panel.append(
      p(
        t("Awaiting confirmation until ", "等待确认，截止时间 ") +
          new Date(m.pending.deadline * 1000).toLocaleString(),
      ),
      node("code", m.pending.id),
      button(t("Roll back now", "立即回滚"), () => perform("recoverMcp")),
    );
  for (const { id, request } of m.reviews) {
    const respond = (accept: boolean) => perform("reviewMcp", { id, accept });
    panel.append(
      node("h3", request.operation),
      node("code", request.client),
      node("pre", JSON.stringify(request.description, null, 2)),
      p(
        t("Device ", "设备 ") +
          request.target +
          " · " +
          new Date(request.expires * 1000).toLocaleString(),
      ),
      actions(
        button(t("Approve once", "仅批准一次"), () => respond(true)),
        button(t("Reject", "拒绝"), () => respond(false)),
      ),
    );
  }
  return panel;
}

let recentMcpAddress: { directory?: string; address: string } | undefined;
function remoteSettings(m: Model) {
  const panel = section(t("Remote MCP", "远程 MCP"));
  const remote = m.remoteMcp;
  const certActions = actions(
    button(t("View certificate", "查看证书"), async () => {
      const value = await run<string>("mcpCertificate");
      review(
        t("Remote MCP certificate", "远程 MCP 证书"),
        group(
          "stack",
          p(
            t(
              "Verify the public certificate independently before trusting it.",
              "请通过可信渠道核对公开证书后再信任。",
            ),
          ),
          node("pre", value),
        ),
        t("Copy certificate", "复制证书"),
        () => copy(value),
      );
    }),
    button(t("Download certificate", "下载证书"), async () => {
      await run("exportMcpCertificate");
      $("notice").textContent = t("Certificate exported.", "已导出公开证书。");
    }),
  );
  if (!remote) {
    const address = node("input");
    address.placeholder = "127.0.0.1:9843";
    address.value =
      recentMcpAddress && recentMcpAddress.directory === m.directory
        ? recentMcpAddress.address
        : "127.0.0.1:9843";
    const configure = (operation: string) => {
      const value = address.value.trim();
      if (!value) {
        address.focus();
        return;
      }
      recentMcpAddress = { directory: m.directory, address: value };
      return perform(operation, { address: value });
    };
    const label = node("label", t("Listen address and port", "监听地址和端口"));
    label.append(address);
    panel.append(
      p(
        m.mcpCertificateAvailable
          ? t(
              "Uses the existing certificate. Enter a local IP covered by it.",
              "将复用已有证书，请输入证书覆盖的本机 IP。",
            )
          : t(
              "First start creates a self-signed certificate for this IP. The private key stays in this directory.",
              "首次启动时会为此 IP 生成自签名证书，私钥仅保存在当前目录。",
            ),
      ),
      node("code", m.directory),
      label,
      p(
        t(
          "On loopback, any local user can read status without a key. Other addresses require a pre-shared key for every request.",
          "监听回环地址时，本机所有用户均可免密读取状态。监听其他地址时，每次请求都需要预共享密钥。",
        ),
      ),
      actions(
        ...(!m.mcpCertificateAvailable
          ? [
              button(t("Generate certificate", "生成证书"), () =>
                configure("generateMcpCertificate"),
              ),
            ]
          : []),
        button(
          t("Start Remote MCP", "启动远程 MCP"),
          () => configure("remoteMcp"),
          true,
        ),
      ),
    );
    if (m.mcpCertificateAvailable) panel.append(certActions);
    return panel;
  }
  panel.append(certActions);
  const issue = (write: boolean, rotate?: string, access?: Access) => {
    const description = access
      ? access.scopes.join(", ")
      : write
        ? t(
            "This client can read status, run configured probes and change proxy preferences without further prompts.",
            "此客户端可以读取状态、执行已配置的测速和更改节点偏好，无需再次确认。",
          )
        : t(
            "This client can read Ingress health.",
            "此客户端可以读取 Ingress 健康状态。",
          );
    review(
      t("Authorize a pre-shared key", "授权预共享密钥"),
      p(description),
      t("Authorize", "授权"),
      async () => {
        const { token } = await run<{ token: string }>("issueMcp", {
          write,
          rotate,
          access,
        });
        const secret = node("code", token);
        review(
          t("Save this key now", "请立即保存此密钥"),
          group(
            "stack",
            p(t("This key is shown only once. Store it in your client's credential store.", "密钥仅显示一次，请将其保存到客户端的凭据存储中。")),
            secret,
          ),
          t("Done", "完成"),
          () => {},
        );
        const clearSecret = () => {
          if (dialog.open) return;
          secret.remove();
          dialog.removeEventListener("close", clearSecret);
        };
        dialog.addEventListener("close", clearSecret);
        await refresh();
      },
    );
  };
  panel.append(
    node("code", remote.url),
    p(
      remote.loopbackReadOnly
        ? t(
            "Any local user can read status without a key. For additional permissions, send Authorization: Bearer <key>.",
            "本机所有用户均可免密读取状态。如需其他权限，请发送 Authorization: Bearer <key>。",
          )
        : t(
            "Every request requires a pre-shared key. Send Authorization: Bearer <key>.",
            "每次请求都需要预共享密钥。请发送 Authorization: Bearer <key>。",
          ),
    ),
    button(t("Copy HTTPS configuration", "复制 HTTPS 配置"), () =>
      copy(
        JSON.stringify(
          { mcpServers: { pathchord: { url: remote.url } } },
          null,
          2,
        ),
      ),
    ),
    p(
      remote.certificateUntil
        ? t("Certificate expires ", "证书到期时间 ") +
            new Date(remote.certificateUntil * 1000).toLocaleString()
        : "",
    ),
    p(
      t(
        "Keys stay valid until revoked or rotated. Stopping the listener or quitting the desktop revokes all keys.",
        "密钥在撤销或轮换前持续有效。停止监听或退出桌面客户端会撤销所有密钥。",
      ),
    ),
    button(t("Stop remote MCP", "停止远程 MCP"), () =>
      perform("remoteMcp", { address: null }),
    ),
  );
  if (!remote.running) {
    panel.append(p(t("Listener unavailable", "监听不可用")));
    return panel;
  }
  panel.append(
    actions(
      button(t("New read-only key", "新建只读密钥"), () => issue(false)),
      button(t("New node management key", "新建节点管理密钥"), () =>
        issue(true),
      ),
    ),
  );
  if (m.management)
    panel.append(
      button(t("Custom key", "自定义密钥"), () =>
        chooseGrant(m.management!, false, (a) =>
          issue(a.scopes.includes("nodes:write"), undefined, a),
        ),
      ),
    );
  const recent = Object.entries(remote.lastSeen ?? {});
  if (recent.length) panel.append(p(t("Recent clients", "最近访问的客户端")));
  for (const [client, seen] of recent) {
    panel.append(
      node("code", client),
      p(
        t("Last request ", "最近请求 ") +
          new Date(seen * 1000).toLocaleString(),
      ),
    );
  }
  for (const { id, write, access } of remote.clients) {
    panel.append(
      node("code", id),
      p(
        access?.scopes.join(", ") ??
          (write ? "status:read + nodes:write" : "status:read"),
      ),
      actions(
        button(t("Rotate", "轮换"), () => issue(write, id, access)),
        button(t("Revoke", "撤销"), () => perform("revokeMcp", { id })),
      ),
    );
  }
  return panel;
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
  else if (model.hasTun) {
    const m = model;
    const use = node("input");
    use.type = "checkbox";
    const label = node(
      "label",
      t(
        "Route system traffic through TUN for this session",
        "本次运行通过 TUN 接管系统流量",
      ),
    );
    label.prepend(use);
    const field = node("select");
    field.setAttribute("aria-label", t("Physical uplink", "物理出口网卡"));
    const primary = m.preferences.links?.primary;
    field.add(new Option(t("Choose physical uplink", "选择物理出口网卡"), ""));
    for (const name of m.interfaces ?? [])
      if (name.toLowerCase() !== "pathchord" && (!primary || primary === name))
        field.add(new Option(name, name, false, primary === name));
    const body = group(
      "stack",
      p(
        t(
          "Windows requests UAC for the adapter helper. Linux may request network authorization. Leave unchecked to create only the adapter.",
          "Windows 将请求 UAC 授权启动网卡辅助进程，Linux 可能请求网络权限。保持未勾选则只创建网卡。",
        ),
      ),
      label,
      field,
      p(
        t(
          "Capture adds temporary IPv4 and IPv6 routes. More specific routes take priority. Stopping releases the adapter and its routes. Connections may be interrupted.",
          "接管会添加临时 IPv4 和 IPv6 路由，更具体的路由优先。停止时释放网卡和对应路由，可能中断连接。",
        ),
      ),
    );
    const ok = review(
      t("Start TUN", "启动 TUN"),
      body,
      t("Start", "启动"),
      () =>
        use.checked
          ? perform("startCapture", {
              interface: field.value,
              revision: m.captureRevision,
            })
          : perform("start"),
    );
    const sync = () => {
      field.disabled = !use.checked || !!primary;
      ok.disabled = use.checked && !field.value;
    };
    use.onchange = field.onchange = sync;
    sync();
  } else if (model.networkAdmin)
    review(
      t("Start network capture?", "启动网络接管？"),
      p(
        t(
          "Network capture needs network privileges. Linux may request authorization. Windows requires a provisioned Wintun driver and device permissions. Host routing remains administrator-managed.",
          "此配置需要网络权限。Linux 可能请求授权，Windows 需要 Wintun 驱动和设备权限。主机路由仍由管理员配置。",
        ),
      ),
      t("Start", "启动"),
      () => perform("start"),
    );
  else void perform("start");
}
function volume(bytes: number) {
  const i = Math.min(4, Math.floor(Math.log2(Math.max(1, bytes)) / 10));
  return (
    (bytes / 1024 ** i).toFixed(i ? 1 : 0) +
    " " +
    ["B", "KiB", "MiB", "GiB", "TiB"][i]
  );
}
type Sample = {
  time: number;
  up: number;
  down: number;
  owner: string;
  uptime: number;
};
let previous: Sample | undefined;
let rates: { time: number; up: number; down: number }[] = [];
function chart(m: Model) {
  const time = performance.now();
  const owner = [m.owner, m.endpoint].join("/");
  const last = previous;
  previous = m.payload
    ? { ...m.payload, time, owner, uptime: m.uptime ?? 0 }
    : undefined;
  if (
    !previous ||
    !last ||
    owner !== last.owner ||
    previous.uptime < last.uptime ||
    time - last.time > 11000 ||
    previous.up < last.up ||
    previous.down < last.down
  )
    rates = [];
  else if (time > last.time) {
    const elapsed = (time - last.time) / 1000;
    rates = rates.filter((r) => time - r.time <= 30000);
    rates.push({
      time,
      up: (previous.up - last.up) / elapsed,
      down: (previous.down - last.down) / elapsed,
    });
  }
  if (!previous) return;
  const current = rates.at(-1);
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 600 80");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("rates");
  const peak = Math.max(1, ...rates.flatMap((r) => [r.up, r.down]));
  const legend = group("actions");
  for (const k of ["up", "down"] as const) {
    const line = document.createElementNS(svg.namespaceURI, "polyline");
    line.setAttribute(
      "points",
      rates
        .map((r) =>
          [600 - (time - r.time) / 50, 76 - (r[k] / peak) * 72].join(","),
        )
        .join(" "),
    );
    line.setAttribute("class", k);
    svg.append(line);
    legend.append(
      node(
        "strong",
        (k === "up" ? "↑ " : "↓ ") +
          (current ? volume(current[k]) + "/s" : "—") +
          " · " +
          volume(previous[k]),
        k,
      ),
    );
  }
  screen.append(
    section(
      t("Payload · last 30 seconds", "应用流量 · 最近 30 秒"),
      legend,
      svg,
    ),
  );
}
let search = "",
  health = "",
  sort = "name";
function namedRoute(value: string) {
  const names = model?.displayNames;
  if (!names) return value;
  const key = value.replace(/^Proxy\//, "TransitProxy/");
  const alias = names[key];
  return alias ? value.slice(0, value.indexOf("/") + 1) + alias : value;
}
function nodeList(
  panel: HTMLElement,
  list: Rows,
  m: Model,
  aliases?: Map<string, string>,
) {
  const input = node("input");
  input.type = "search";
  input.placeholder = t("Search nodes or providers", "搜索节点或订阅");
  input.value = search;
  input.setAttribute("aria-label", input.placeholder);
  const filter = node("select"),
    order = node("select");
  filter.setAttribute("aria-label", t("Health", "健康状态"));
  order.setAttribute("aria-label", t("Sort", "排序"));
  for (const [v, label] of [
    ["", t("All", "全部")],
    ["up", t("Up", "正常")],
    ["down", t("Down", "离线")],
    ["degraded", t("Degraded", "降级")],
    ["unknown", unknown()],
    ["eligible", t("Eligible", "可用")],
  ])
    filter.add(new Option(label, v));
  for (const [v, label] of [
    ["name", t("Name", "名称")],
    ["latency", t("Latency", "延迟")],
    ["protocol", t("Protocol", "协议")],
  ])
    order.add(new Option(label, v));
  if (m.owner === "none") {
    filter.hidden = true;
    order.querySelector('option[value="latency"]')?.remove();
  }
  filter.value = m.owner === "none" ? "" : health;
  order.value = m.owner === "none" && sort === "latency" ? "name" : sort;
  const tools = actions(input, filter, order),
    body = group("stack");
  if (m.owner === "desktop")
    tools.append(
      button(t("Probe nodes", "探测节点"), () =>
        perform(
          "probe",
          { generation: m.generation },
          t(
            "Probe queued. Refresh to see results.",
            "已请求探测，请刷新查看结果。",
          ),
        ),
      ),
    );
  panel.append(tools, body);
  const latency = (r: Item) => Number(r["observed.rtt_ms"] ?? Infinity);
  function draw() {
    search = input.value;
    if (m.owner !== "none") health = filter.value;
    sort = order.value;
    const visible = list.items
      .filter(
        (r) =>
          (!filter.value ||
            (filter.value === "eligible"
              ? r.eligible
              : r["observed.state"] === filter.value)) &&
          [
            r.id,
            r.name,
            aliases?.get(String(r.id)),
            r.protocol,
            r["source.subscription"],
            m.displayNames?.["Subscription/" + r["source.subscription"]],
          ]
            .join(" ")
            .toLowerCase()
            .includes(search.toLowerCase()),
      )
      .sort(
        (a, b) =>
          (sort === "latency"
            ? latency(a) - latency(b)
            : String(a[sort]).localeCompare(String(b[sort]))) ||
          String(a.id).localeCompare(String(b.id)),
      );
    body.replaceChildren(p(visible.length + " / " + list.items.length));
    for (const r of visible) {
      const row = group(
        "line",
        node("strong", aliases?.get(String(r.id)) ?? String(r.name || r.id)),
        p(
          [
            r.protocol,
            m.displayNames?.["Subscription/" + r["source.subscription"]] ??
              r["source.subscription"],
            m.owner === "none" ? unknown() : r["observed.state"],
            m.owner === "none" ? "" : Number.isFinite(latency(r)) ? latency(r) + " ms" : "—",
            r["observed.diagnostic.code"],
          ]
            .filter(Boolean)
            .join(" · "),
        ),
      );
      if (m.owner === "desktop") {
        const b = button(
          r.preferred
            ? t("Clear preference", "取消偏好")
            : t("Prefer", "设为偏好"),
          () =>
            perform("prefer", {
              id: r.preferred ? "" : r.id,
              generation: r.generation,
            }),
          !!r.preferred,
        );
        b.disabled = !r.preferred && !r.eligible;
        row.append(b);
      }
      body.append(row);
    }
    if (list.more)
      body.append(p(t("Showing a partial inventory.", "列表未全部加载。")));
  }
  input.oninput = filter.onchange = order.onchange = draw;
  draw();
}
async function liveFlows(seq: number) {
  try {
    const data = await run<Rows & { hits: Record<string, number> }>("payload");
    if (seq !== epoch || !data) return;
    const panel = section(t("Live routes", "实时路由"));
    for (const item of data.items)
      panel.append(
        group(
          "line",
          node(
            "code",
            "#" +
              item.id +
              " · " +
              (model?.displayNames?.["Listener/" + item.listener] ??
                item.listener) +
              " · " +
              item.protocol,
          ),
          node("strong", namedRoute(String(item.route))),
          p("↑ " + volume(Number(item.up)) + " ↓ " + volume(Number(item.down))),
        ),
      );
    if (!data.items.length)
      panel.append(p(t("No active flows", "暂无活动流量")));
    if (data.more) panel.append(p(t("Partial list", "仅显示部分连接")));
    screen.append(panel);
    if (data.hits)
      screen.append(
        section(
          t("Rule matches since start", "启动后规则命中"),
          ...Object.entries(data.hits).map(([id, n]) =>
            group(
              "line",
              node("code", namedRoute(id)),
              node("strong", String(n)),
            ),
          ),
        ),
      );
  } catch {
    if (seq === epoch)
      screen.append(p(t("Live routes unavailable", "实时路由不可用")));
  }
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
        : t("Start local service", "启动本地服务");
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
        : m.enabled
          ? t(
              "System proxy requested. Check its effect under System proxy.",
              "已请求系统代理，请在系统代理卡片中核验实际状态。",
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
        : t("Local Ingress", "本地 Ingress"),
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
  if (m.capture)
    hero.append(
      p(t("System TUN active", "系统 TUN 接管中") + " · " + m.capture),
    );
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
    [m.displayNames?.["Listener/"+l?.id], l?.kind??unknown()].filter(Boolean).join(" · "),
  );
  if (l)
    address.append(
      button(t("Copy address", "复制地址"), () => copy(String(l.bind))),
    );
  const manual = m.owner_scope === "unsupported" || m.owner === "external";
  const proxy = metric(
    t("System proxy", "系统代理"),
    manual
      ? t("Manual", "手动配置")
      : m.enabled
        ? t("Unverified", "待核验")
        : m.enabled === false
          ? t("Off", "未启用")
          : unknown(),
    manual
      ? t("Copy a listener address", "复制监听地址使用")
      : t("Windows user settings", "Windows 用户设置"),
  );
  if (active() && m.owner_scope === "unchecked" && !m.unavailable) {
    proxy.append(
      button(t("Check settings", "核验设置"), async () => {
        if (busy) return;
        const started = epoch;
        busy = true;
        try {
          const info = await run<
            Pick<
              Model,
              | "owner_scope"
              | "enabled"
              | "activation_available"
              | "effect_verified"
            > & { listener_id?: string }
          >("reviewProxy");
          if (started !== epoch || dialog.open) return;
          if (
            info.owner_scope !== "interactive_user" ||
            !info.activation_available ||
            typeof info.enabled !== "boolean"
          ) {
            throw "denied";
          }
          const current = info.enabled
            ? m.listeners?.items.find((item) => item.id === info.listener_id)
            : l;
          if (!current && !info.enabled) throw "missing";
          const state = info.enabled
            ? info.effect_verified
              ? t("Verified", "已核验")
              : t("Settings changed or unavailable", "设置已变化或无法核验")
            : t("Disabled", "已停用");
          review(
            t("Change system proxy", "更改系统代理"),
            group(
              "stack",
              p(t("Current Windows user", "当前 Windows 用户") + " · " + state),
              node("code", String(current?.bind ?? info.listener_id ?? "—")),
            ),
            info.enabled ? t("Restore", "恢复设置") : t("Enable", "启用"),
            () =>
              perform("proxy", {
                id: current?.id ?? "",
                generation: m.generation,
                enabled: !info.enabled,
              }),
          );
        } finally {
          busy = false;
        }
      }),
    );
  }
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
function showInvitation(v: Preview, body: HTMLElement) {
  const invitation = v.invitation!;
  const origin = node("code", invitation.origin);
  origin.className = "origin";
  body.prepend(
    group("stack", node("strong", t("Pairing service", "登记服务")), origin),
  );
  body.append(
    group(
      "stack",
      node("strong", t("This device", "本机身份")),
      node("code", invitation.device),
      node("code", invitation.fingerprint),
    ),
  );
  const verify = node(
    "label",
    t(
      "I independently verified the HTTPS origin, Egress ID, endpoints and full fingerprint.",
      "我已通过可信渠道核对 HTTPS 来源、Egress ID、端点和完整指纹。",
    ),
  );
  const check = node("input");
  check.type = "checkbox";
  verify.prepend(check);
  const status = node("div");
  status.setAttribute("role", "status");
  const feedback = node("div");
  feedback.setAttribute("role", "alert");
  body.append(status, verify, feedback);
  const token = v.token;
  const ok = $<HTMLButtonElement>("confirm");
  const cancel = $<HTMLButtonElement>("cancel");
  let current = invitation,
    closed = false;
  const close = () => {
    if (closed) return;
    closed = true;
    dialog.close();
    dialog.oncancel = null;
    cancel.onclick = ok.onclick = null;
    ok.hidden = false;
    $("body").replaceChildren();
  };
  function discard() {
    if (closed) return;
    close();
    void run("discard", { token }).catch(error);
  }
  function render() {
    const { state, expiresAtMs } = current;
    const descriptions = {
      issued: t(
        "Send only your device ID and public fingerprint to request approval. No request has been sent.",
        "核对后将向登记服务发送本机 ID 和公开指纹，等待管理员审批。尚未发送请求。",
      ),
      pending: t(
        "Waiting for administrator approval under Devices → Pairing invitations. Choose Check approval after the administrator approves. Closing discards the private receipt on this device. It does not cancel your request on Egress.",
        "等待管理员在「设备 → 配对邀请」中核验并批准，然后点击「查询审批结果」。关闭后本机会丢弃查询回执，Egress 端的申请仍然有效。",
      ),
      approved: t(
        "Approved. Add this Egress and review your routes.",
        "已批准。添加 Egress 后请检查路由。",
      ),
      rejected: t(
        "The administrator rejected this request. Contact the administrator before trying again.",
        "管理员已拒绝申请。请联系管理员核实。",
      ),
      expired: t(
        "The invitation expired. Ask for a new one.",
        "邀请已过期。请向管理员索取新邀请。",
      ),
      cancelled: t(
        "The administrator cancelled the invitation. Ask for a new one.",
        "管理员已取消邀请。请向管理员索取新邀请。",
      ),
    };
    status.className =
      state === "approved"
        ? "ok"
        : state === "pending" || state === "issued"
          ? ""
          : "warning";
    status.textContent = descriptions[state];
    if (state === "pending" && expiresAtMs) {
      status.append(
        p(
          t("Expires ", "有效期至 ") +
            new Date(expiresAtMs).toLocaleString(zh ? "zh-CN" : "en"),
        ),
      );
    }
    verify.hidden = state !== "issued";
    ok.hidden = !["issued", "pending", "approved"].includes(state);
    ok.disabled = state === "issued" && !check.checked;
    ok.textContent =
      state === "issued"
        ? t("Submit request", "提交申请")
        : state === "pending"
          ? t("Check approval", "查询审批结果")
          : saveLabel(v);
    cancel.textContent =
      state === "issued" ? t("Cancel", "取消") : t("Close", "关闭");
  }
  $("title").textContent = t("Review invitation", "核对邀请");
  $("body").replaceChildren(body);
  cancel.onclick = discard;
  dialog.oncancel = (event) => {
    event.preventDefault();
    discard();
  };
  check.onchange = () => {
    ok.disabled = !check.checked;
  };
  ok.onclick = async () => {
    if (closed || ok.disabled || ok.hidden) return;
    if (current.state === "approved") {
      close();
      await perform("save", { token });
      return;
    }
    const submit = current.state === "issued";
    if (submit && !check.checked) return;
    ok.disabled = check.disabled = true;
    feedback.textContent = "";
    status.textContent = submit
      ? t("Submitting…", "正在提交…")
      : t("Checking…", "正在查询…");
    try {
      const updated = await run<Preview>(
        submit ? "submitInvitation" : "checkInvitation",
        { token },
      );
      if (closed) return;
      const next = updated.invitation;
      if (
        !next ||
        updated.token !== token ||
        next.origin !== invitation.origin ||
        next.device !== invitation.device ||
        next.fingerprint !== invitation.fingerprint ||
        next.state === "issued"
      )
        throw "conflict";
      current = next;
      render();
    } catch (reason) {
      if (closed) return;
      render();
      feedback.className = "warning";
      if (reason === "exchange" && !submit) {
        feedback.textContent = t(
          "Could not check approval. Check your network and try again. Your receipt is still available.",
          "查询失败，请检查网络后重试。本机仍保留查询回执。",
        );
      } else {
        feedback.textContent = errorText(reason);
        ok.hidden = verify.hidden = true;
        status.textContent = "";
        cancel.textContent = t("Close", "关闭");
      }
    }
    (ok.hidden ? cancel : ok).focus();
  };
  render();
  dialog.showModal();
}

async function preview(type: string | Blob, args: object = {}) {
  if (busy || dialog.open) return;
  busy = true;
  $("notice").textContent = "";
  const started = epoch;
  let v: Preview;
  try {
    v =
      typeof type === "string"
        ? await run<Preview>(type, args)
        : await scanImage(type);
  } finally {
    busy = false;
  }
  if (started !== epoch || dialog.open) {
    await run("discard", { token: v.token });
    return;
  }
  showPreview(v, type === "card" || type === "qr" || type instanceof Blob);
}

function saveLabel(v: Preview) {
  if (v.running) return t("Save and restart", "保存并重启");
  return v.card || v.invitation
    ? t("Add Egress", "添加 Egress")
    : t("Replace settings", "替换本地设置");
}

function showPreview(v: Preview, card: boolean) {
  card = card || !!v.card || !!v.invitation;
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
  if (card)
    body.append(
      p(
        t(
          "Keeps current routes. Existing selectors may use this Egress. A card alone does not grant access.",
          "保留现有路由。已有选择器可能匹配此 Egress。导入连接卡不代表已获授权。",
        ),
      ),
    );
  else body.append(p(t("Replaces all local listeners, routes, providers and Egress entries. Your device identity stays unchanged.", "将替换所有本地监听、路由、订阅和 Egress，保留本机身份。")));
  if (v.running) body.append(p(t("Restarting closes active connections.", "重启将断开现有连接。")));
  if (v.invitation) return showInvitation(v, body);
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
    saveLabel(v),
    () => perform("save", { token: v.token }),
  );
  ok.disabled = true;
  check.onchange = () => {
    ok.disabled = !check.checked;
  };
  const discard = () => {
    dialog.close();
    void run("discard", { token: v.token }).catch(error);
  };
  $("cancel").onclick = discard;
  dialog.oncancel = (event) => {
    event.preventDefault();
    discard();
  };
}
async function identity(device: DeviceRequest) {
  const seq = epoch;
  const data = await run<{ request: string; matrix: boolean[][] }>("identity");
  if (seq !== epoch || dialog.open) return;
  const current = JSON.parse(data.request);
  if (
    current.ingressId !== device.ingressId ||
    current.publicKey !== device.publicKey
  )
    throw "identity";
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
async function scanImage(image: Blob) {
  if (!image.size || image.size > 8 * 1024 * 1024) throw "qrImage";
  return window.__TAURI__.core.invoke<Preview>(
    "scan_qr",
    await image.arrayBuffer(),
  );
}

// Only consume a user-initiated image paste on Egress or its paste field.
// Text stays in the private entry field until the user presses Review.
document.addEventListener("paste", (event) => {
  if (editing || page !== 1 || busy || model?.owner === "external") return;
  if (dialog.open && event.target !== document.getElementById("pairing-input"))
    return;
  const files = event.clipboardData?.files;
  if (!files?.length || !files[0].type.startsWith("image/")) return;
  event.preventDefault();
  if (dialog.open) $("cancel").click();
  if (files.length !== 1) return error("multipleQr");
  void preview(files[0]).catch(error);
});

// Camera access starts only from this explicit action. Never retain a frame
// or leave a recording track alive while the review or QR fallback is open.
async function camera() {
  if (busy || dialog.open) return;
  if (!navigator.mediaDevices?.getUserMedia) throw "camera";
  const video = node("video");
  video.muted = true;
  video.playsInline = true;
  const note = p(
    t(
      "Point the camera at one QR code. You will review it before any request is sent.",
      "请对准一个二维码，识别后先核对信息再提交。",
    ),
  );
  note.setAttribute("role", "status");
  let closed = false,
    stream: MediaStream | undefined,
    timer: number | undefined;
  const cancel = $("cancel"),
    ok = $<HTMLButtonElement>("confirm");
  const onHidden = () => {
    if (document.hidden) close();
  };
  function close() {
    if (closed) return;
    closed = true;
    window.clearTimeout(timer);
    stream?.getTracks().forEach((track) => track.stop());
    video.srcObject = null;
    window.removeEventListener("pagehide", close);
    document.removeEventListener("visibilitychange", onHidden);
    ok.hidden = false;
    cancel.onclick = dialog.oncancel = null;
    dialog.close();
    $("body").replaceChildren();
  }
  function failed() {
    if (closed) return;
    close();
    error("camera");
  }
  $("title").textContent = t("Scan QR code", "扫码登记");
  $("body").replaceChildren(note, video);
  ok.hidden = true;
  cancel.textContent = t("Cancel", "取消");
  cancel.onclick = close;
  dialog.oncancel = (event) => {
    event.preventDefault();
    close();
  };
  window.addEventListener("pagehide", close);
  document.addEventListener("visibilitychange", onHidden);
  dialog.showModal();
  try {
    stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment" },
      audio: false,
    });
    if (closed) {
      stream.getTracks().forEach((track) => track.stop());
      return;
    }
    stream
      .getVideoTracks()
      .forEach((track) =>
        track.addEventListener("ended", failed, { once: true }),
      );
    video.srcObject = stream;
    await video.play();
    const read = async () => {
      if (closed) return;
      // Bound each frame and wait for native decoding before asking for another.
      const scale = Math.min(
        1,
        1280 / Math.max(video.videoWidth, video.videoHeight),
      );
      const canvas = node("canvas");
      canvas.width = Math.round(video.videoWidth * scale);
      canvas.height = Math.round(video.videoHeight * scale);
      canvas
        .getContext("2d")!
        .drawImage(video, 0, 0, canvas.width, canvas.height);
      const frame = await new Promise<Blob | null>((resolve) =>
        canvas.toBlob(resolve),
      );
      canvas.width = canvas.height = 0;
      if (closed) return;
      if (!frame) throw "camera";
      busy = true;
      try {
        const v = await scanImage(frame);
        if (closed) {
          await run("discard", { token: v.token });
          return;
        }
        close();
        showPreview(v, true);
        return;
      } catch (reason) {
        if (closed) return;
        if (reason !== "noQr" && reason !== "multipleQr") {
          close();
          error(reason);
          return;
        }
        note.textContent =
          reason === "multipleQr"
            ? errorText(reason)
            : t("Looking for a QR code…", "正在识别二维码…");
      } finally {
        busy = false;
      }
      timer = window.setTimeout(() => void read().catch(failed), 350);
    };
    await read();
  } catch {
    failed();
  }
}

async function openEditor(
  m: Model,
  name: string,
  startOnRoutes: boolean,
  focus?: string | number,
  selectKind?: string,
) {
  const seq = epoch;
  const panel = await editProfile(
    name,
    m.owner === "desktop",
    () => navigate(startOnRoutes ? 7 : page),
    async () => {
      editing = false;
      await refresh();
      $("notice").textContent =
        m.owner === "desktop"
          ? t(
              "Settings applied. Local Ingress restarted.",
              "配置已应用，本地 Ingress 已重启。",
            )
          : t(
              "Saved. Start Ingress to apply changes.",
              "已保存，启动 Ingress 后生效。",
            );
    },
    startOnRoutes,
    focus,
    selectKind,
  );
  if (seq !== epoch) return;
  editorDirty = panel.isDirty;
  editing = true;
  $("notice").textContent = "";
  screen.replaceChildren(panel);
}
function resourceId({
  name,
  namespace: ns,
}: {
  name: string;
  namespace?: string;
}) {
  return ns && ns !== "default"
    ? "@" + new TextEncoder().encode(ns).length + ":" + ns + "/" + name
    : name;
}

type DeviceRequest = { ingressId: string; publicKey: string; json: string };
async function deviceRequest(m: Model): Promise<DeviceRequest> {
  const json = await run<string>("publicRequest");
  const request = JSON.parse(json);
  if (
    request.v !== 1 ||
    request.kind !== "request" ||
    request.ingressId !== m.preferences.device ||
    !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(request.ingressId) ||
    typeof request.publicKey !== "string" ||
    !/^[\w-]{42}[AEIMQUYcgkosw048]$/.test(request.publicKey) ||
    /^A+$/.test(request.publicKey)
  )
    throw "identity";
  const { ingressId, publicKey } = request;
  return {
    ingressId,
    publicKey,
    json: JSON.stringify({ v: 1, kind: "request", ingressId, publicKey }),
  };
}

function enrollmentCommand(request: DeviceRequest, target?: string) {
  // Never interpolate the human-readable alias or arbitrary namespace text into a shell.
  if (target && !validResourceId(target)) return "";
  const bound = target ? " --egress-id " + target : "";
  return (
    "pathchordctl enroll add" +
    bound +
    " --ingress-id " +
    request.ingressId +
    " --public-key " +
    request.publicKey
  );
}

function authorizationGuide(request: DeviceRequest, target?: string) {
  const guide = node("details");
  guide.className = "enroll-guide";
  const command = enrollmentCommand(request, target);
  const steps = node("ol");
  for (const step of [
    t(
      "Open the Egress Web console and choose Devices → Add device.",
      "登录 Egress Web 控制台，进入「设备 → 添加设备」。",
    ),
    t(
      "Import the request JSON file or QR image, or enter the device ID and fingerprint.",
      "导入登记请求 JSON 文件或二维码图片，也可以手动填写设备 ID 和指纹。",
    ),
    t(
      "Verify both values independently with the device owner, then choose Enroll.",
      "通过独立可信渠道与设备持有人核对 ID 和完整指纹，再点「登记」。",
    ),
    t(
      "Choose Connection card, enter a reachable host and port and send the JSON or QR to Ingress.",
      "点击「连接卡」，填写客户端可达的地址和端口，将生成的 JSON 或二维码交给 Ingress。",
    ),
  ])
    steps.append(node("li", step));
  const web = node("details");
  web.append(
    node("summary", t("Web console (optional)", "Web 控制台（可选）")),
    p(t("The Egress Web console is disabled by default. Use these steps only if the administrator has enabled it.",
      "Egress 默认不开启 Web 控制台。仅在管理员已启用时使用以下步骤。")),
    steps,
  );
  guide.append(
    node(
      "summary",
      target
        ? t("Authorization guide", "授权指引")
        : t("How do I authorize this device?", "如何在 Egress 上授权本设备？"),
    ),
    node("h3", t("Command line", "命令行")),
    p(
      t(
        "On the Egress host, verify the service, device ID and complete fingerprint before running this command. It grants access immediately.",
        "在 Egress 主机上核对目标服务、设备 ID 和完整指纹。以下命令会直接授权，请核验后再执行。",
      ),
    ),
    command
      ? node("code", command, "enroll-command")
      : p(
          t(
            "Use the public request file for this ID.",
            "请使用公开登记请求文件办理登记。",
          ),
        ),
    ...(target && command
      ? [
          button(t("Copy authorization command", "复制授权命令"), () =>
            copy(command),
          ),
        ]
      : []),
    p(
      t(
        "For a custom control endpoint, add --socket PATH after pathchordctl. Check the record with",
        "使用自定义控制端点时，在 pathchordctl 后加 --socket 路径。查看登记记录可执行",
      ),
    ),
    node(
      "code",
      "pathchordctl describe enrollment " + request.ingressId,
      "enroll-command",
    ),
    p(
      t(
        "To export a card, replace the example address with a reachable Egress endpoint.",
        "导出连接卡时，将示例地址替换为客户端可达的 Egress 端点。",
      ),
    ),
    node(
      "code",
      "pathchordctl enroll export --endpoint exit.example.org:7443 --file connection.json",
      "enroll-command",
    ),
    p(
      t(
        "Back on Ingress, import the card, independently verify the server fingerprint and check Routes. A saved card alone does not prove access.",
        "回到 Ingress 导入连接卡，独立核对服务器指纹并检查路由。保存连接卡不代表已经获准接入。",
      ),
    ),
    web,
  );
  return guide;
}

function connectionEvidence(
  m: Model,
  id: string,
  sessions?: Rows,
  paths?: Rows,
) {
  const info = group("connection-evidence");
  const all = sessions?.items.filter((s) => s.egress_id === id) ?? [];
  const fresh = all.filter((s) => s.freshness === "fresh");
  const live = fresh.filter(
    (s) =>
      ["active", "degraded"].includes(String(s.state)) &&
      Number(s.ready_paths) > 0,
  );
  const observed =
    paths?.items.filter(
      (path) =>
        path.freshness === "fresh" &&
        path.egress_id === id &&
        live.some((s) => s.session_id && s.session_id === path.session_id) &&
        ["active", "degraded"].includes(String(path.state)),
    ) ?? [];
  const details = node("details");
  details.append(node("summary", t("Connection diagnostics", "连接诊断")));
  let message: string;
  if (m.owner === "none")
    message = t(
      "Ingress stopped. Start it from Overview to check connectivity.",
      "Ingress 已停止，请从概览启动后检查连接。",
    );
  else if (!sessions || (!fresh.length && (all.length || sessions.more)))
    message = t(
      "Current session status unavailable. Refresh to retry.",
      "会话观测不完整或已过期，请刷新后重试。",
    );
  else if (live.length) {
    const ready = live.reduce((n, s) => n + Number(s.ready_paths), 0);
    const samples = observed.flatMap((path) =>
      typeof path.rtt_ms === "number" ? [path.rtt_ms] : [],
    );
    const parts = [
      t("Connected", "已连接"),
      live.length + t(" Sessions", " 个会话"),
      ready + t(" ready Paths", " 条就绪路径"),
    ];
    if (samples.length)
      parts.push(
        t("Lowest observed RTT ", "已观测最低 RTT ") +
          Math.min(...samples) +
          " ms",
      );
    message = parts.join(" · ");
    info.classList.add("ok");
    for (const session of live)
      details.append(node("code", "Session · " + session.session_id));
    for (const path of observed)
      details.append(
        p(
          "Path · " +
            path.path_id +
            " · " +
            (typeof path.rtt_ms === "number" ? path.rtt_ms + " ms" : unknown()),
        ),
      );
    if (!paths || paths.more || sessions.more || observed.length < ready)
      details.append(
        p(t("Some observations are unavailable.", "部分观测暂不可用。")),
      );
  } else {
    message = t(
      "Not connected · authorization unknown",
      "未连接 · 授权状态未知",
    );
    if (fresh.some((s) => s.admission_rejected))
      details.append(
        p(
          t(
            "Path admission rejected. Verify the device record and server policy on Egress.",
            "路径准入被拒绝，请核对 Egress 设备登记记录和服务端策略。",
          ),
        ),
      );
    if (fresh.some((s) => s.admission_error || s.admission_timeout))
      details.append(
        p(
          t(
            "Path handshake failed or timed out. Verify server identity, endpoint and TLS configuration.",
            "路径握手失败或超时，请核对服务器身份、端点和 TLS 设置。",
          ),
        ),
      );
    if (fresh.some((s) => s.connect_error || s.connect_timeout))
      details.append(
        p(
          t(
            "Connection failed or timed out. Check the endpoint, firewall and Transit Proxy.",
            "连接失败或超时，请检查端点、防火墙和中转节点。",
          ),
        ),
      );
    if (fresh.some((s) => s.eligible_transit_count === 0))
      details.append(
        p(
          t(
            "No eligible Transit Proxy. Check node health and filters.",
            "没有符合条件的中转节点，请检查节点状态和筛选条件。",
          ),
        ),
      );
    details.append(
      p(
        t(
          "Check that routing selects this Egress, verify its address and ask the administrator to compare the device ID and fingerprint.",
          "请检查路由是否选中该 Egress、地址是否可达，并请管理员核对设备 ID 和指纹。",
        ),
      ),
    );
  }
  info.append(node("strong", message));
  if (details.childElementCount > 1) info.append(details);
  return info;
}

type CachedNodes = Rows & { statuses: Record<string, string> };

async function refreshStoppedProvider(revision: string, id: string, saved = false) {
  const seq = epoch;
  $("notice").textContent = saved
    ? t("Saved. Fetching nodes…", "已保存，正在获取节点…")
    : t("Fetching nodes…", "正在获取节点…");
  let message = t("Subscription refreshed.", "订阅已刷新。");
  try {
    await run("subscriptionCache", { revision, refresh: id });
  } catch {
    message = saved
      ? t("Saved, but the download failed. Check the URL and retry.", "订阅已保存，获取节点失败。请检查地址后重试。")
      : t("Refresh failed. Any valid cached nodes are still available.", "刷新失败，仍可查看有效缓存中的节点。");
  }
  if (epoch !== seq) return;
  await refresh();
  if (epoch !== seq + 1) return;
  $("notice").textContent = message;
  for (const details of screen.querySelectorAll<HTMLDetailsElement>("details[data-provider]"))
    if (details.dataset.provider === id) details.open = true;
}

async function localResources(
  m: Model,
  seq: number,
  kind: string,
  request?: DeviceRequest,
) {
  const aliases = new Map<string, string>();
  const label =
    kind === "Subscription"
      ? t("Subscriptions", "订阅")
      : kind === "Egress"
        ? t("Saved Egress servers", "已添加的 Egress")
        : t("Manual nodes", "手动节点");
  const add =
    kind === "Subscription"
      ? t("Add subscription", "添加订阅")
      : kind === "Egress"
        ? t("Enter manually", "手动填写")
        : t("Add node", "添加节点");
  const panel = section(label);
  screen.append(panel);
  const view = await run<{
    revision: string;
    cacheFiles?: Record<string, number | null>;
    rows: {
      desktopDisplayName?: string;
      kind: string;
      metadata: { name: string; namespace?: string };
      spec: {
        endpoints?: { host: string; port: number }[];
        publicKey?: string;
        host?: string;
        port?: number;
        protocol?: string;
        enabled?: boolean;
        source?: { type?: string };
        cache?: { path: string; maxAgeSeconds?: number };
      };
    }[];
  }>("openProfile");
  if (seq !== epoch) return;
  const hasSubscriptions = view.rows.some(r => r.kind === "Subscription");
  const cached = m.owner === "none" && kind !== "Egress" && hasSubscriptions
    ? await run<CachedNodes>("subscriptionCache", { revision: view.revision }).catch(() => undefined)
    : undefined;
  const [liveNodes, providers] =
    kind === "Subscription" && m.owner === "desktop" && !m.unavailable
      ? await Promise.all(
          ["nodes", "subscriptions"].map((kind) =>
            run<Rows>("inventory", { kind }).catch(() => undefined),
          ),
        )
      : [];
  const nodeInventory = liveNodes ?? cached;
  const [sessions, paths] =
    kind === "Egress" && m.owner === "desktop" && !m.unavailable
      ? await Promise.all(
          ["sessions", "paths"].map((kind) =>
            run<Rows>("inventory", { kind }).catch(() => undefined),
          ),
        )
      : [];
  if (seq !== epoch) return;
  let count = 0;
  view.rows.forEach((r, i) => {
    if (r.kind !== kind) return;
    count++;
    const spec = r.spec;
    const id =
      (r.metadata.namespace ? r.metadata.namespace + "/" : "") +
      r.metadata.name;
    const ns = r.metadata.namespace;
    const source = resourceId(r.metadata);
    const display = (ns && ns !== "default" ? ns + "/" : "") + resourceName(r);
    if (r.desktopDisplayName) aliases.set(source, display);
    const endpoints =
      spec.endpoints ||
      (spec.host ? [{ host: spec.host, port: spec.port }] : []);
    const info = group(
      "stack",
      node("strong", display),
      p(
        endpoints
          .map(
            (e) =>
              (e.host.includes(":") ? "[" + e.host + "]" : e.host) +
              ":" +
              e.port,
          )
          .join(" · ") ||
          spec.protocol ||
          spec.source?.type ||
          "",
      ),
    );
    if (kind === "Subscription") {
      info.classList.add("provider-info");
      const runtime = providers?.items.find((item) => item.id === source);
      const cache = spec.cache;
      if (cache?.path) {
        const modified = view.cacheFiles?.[cache.path];
        const diagnostic = runtime?.["cache_metadata.cache_diagnostic"];
        info.append(
          node("code", "state/subscriptions/" + cache.path),
          node(
            "small",
            [
              diagnostic
                ? t("Cache rejected", "缓存未采用") + " · " + diagnostic
                : modified
                  ? t("Cache file updated", "缓存文件更新") +
                    " " +
                    new Date(modified).toLocaleString()
                  : modified === null
                    ? t("Waiting for first cache write", "尚未写入缓存")
                    : t("Cache configured", "已配置缓存"),
              t("Max age", "有效期") +
                " " +
                (cache.maxAgeSeconds ?? 86400) +
                " s",
            ].join(" · "),
          ),
        );
      } else
        info.append(
          node(
            "small",
            t(
              "Save this subscription to enable local caching.",
              "保存此订阅即可启用本地缓存。",
            ),
          ),
        );
      if (runtime?.last_refresh_at)
        info.append(
          node(
            "small",
            t("Last refresh", "最近刷新") +
              " · " +
              new Date(Number(runtime.last_refresh_at)).toLocaleString(),
          ),
        );
      const offline = m.owner === "none";
      const status = cached?.statuses?.[source];
      const refreshable = offline && spec.enabled !== false && spec.source?.type !== "static" && cache?.path;
      if (refreshable) {
        const retry = button(t("Refresh provider", "刷新订阅"), async () => {
          panel.inert = true;
          try {
            await refreshStoppedProvider(view.revision, source);
          } finally {
            panel.inert = false;
          }
        });
        info.append(actions(retry));
      }
      if (offline && status !== "loaded") {
        const reason = spec.enabled === false
          ? t("Subscription disabled", "订阅已停用")
          : status === "expired"
            ? t("Cache expired. Refresh to view nodes.", "缓存已过期，请刷新订阅。")
            : status === "rejected" || status === "unavailable"
              ? t("Cache not accepted. Check the subscription and refresh.", "缓存不可用，请检查并刷新订阅。")
              : !cached
                ? t("Could not read cached nodes.", "无法读取节点缓存。")
                : t("Refresh to download nodes.", "刷新订阅即可获取节点。");
        if (refreshable || spec.enabled === false) info.append(node("small", reason));
      } else if (nodeInventory) {
        const items = nodeInventory.items.filter(
          (item) => item["source.subscription"] === source,
        );
        const details = node("details");
        if (offline) details.dataset.provider = source;
        details.append(
          node(
            "summary",
            (offline ? t("Cached nodes", "缓存节点") : t("Provided nodes", "订阅节点")) +
              " · " +
              items.length +
              (nodeInventory.more ? t(" (partial)", "（部分）") : ""),
          ),
        );
        if (!items.length)
          details.append(
            p(
              t(
                "No nodes reported. Refresh this provider to retry.",
                "暂未获取到节点，请刷新订阅。",
              ),
            ),
          );
        for (const item of items)
          details.append(
            group(
              "line",
              node("span", String(item.name || item.id)),
              node(
                "small",
                [item.protocol, offline ? unknown() : item["observed.state"] ?? unknown(),
                  item["observed.diagnostic.code"]].filter(Boolean).join(
                  " · ",
                ),
              ),
            ),
          );
        info.append(details);
      } else
        info.append(
          node(
            "small",
            t("Node inventory unavailable", "节点列表暂不可用"),
          ),
        );
    }
    if (spec.publicKey)
      info.append(
        node("code", "Egress ID · " + r.metadata.name),
        node("code", spec.publicKey),
      );
    if (kind === "Egress") {
      info.classList.add("enrolled-server");
      info.append(connectionEvidence(m, source, sessions, paths));
      if (request) info.append(authorizationGuide(request, r.metadata.name));
    }
    panel.append(
      group(
        "line",
        info,
        button(t("Edit", "编辑"), () => resourceEditor(m, kind, source)),
      ),
    );
  });
  if (!count)
    panel.append(
      p(
        kind === "Egress"
          ? t(
              "No saved servers. Import a card or invitation, or enter verified server details.",
              "暂未添加服务器。可导入连接卡或邀请，也可手动填写已核验的服务器信息。",
            )
          : t("No entries yet", "暂无记录"),
      ),
    );
  if (kind !== "Egress")
    panel.append(actions(button(add, () => resourceEditor(m, kind), true)));
  if (kind === "TransitProxy" && m.owner === "none" && hasSubscriptions) {
    const nodes = section(
      t("Cached subscription nodes", "订阅节点缓存"),
      p(t(
        "Health is unknown while stopped. Refresh providers in Subscriptions.",
        "服务停止时健康状态未知。可在「订阅」页刷新节点。",
      )),
    );
    screen.append(nodes);
    if (cached?.items.length) nodeList(nodes, cached, m);
    else nodes.append(p(t("No verified cached nodes.", "暂无可用的节点缓存。")));
    nodes.append(button(t("Manage subscriptions", "管理订阅"), () => navigate(6)));
  }
  return aliases;
}

async function resourceEditor(m: Model, kind: string, id?: string) {
  if (m.owner === "external") return;
  const seq = ++epoch;
  const original = await run<{ rows: any[]; revision: string }>("openProfile");
  if (seq !== epoch) return;
  const rows = structuredClone(original.rows);
  const selected =
    id === undefined
      ? undefined
      : rows.findIndex((r) => r.kind === kind && resourceId(r.metadata) === id);
  if (selected === -1) throw "conflict";
  const resource =
    selected === undefined
      ? {
          apiVersion: "pathchord.io/v1",
          kind,
          metadata: {
            name: kind === "Subscription" ? "subscription" : kind.toLowerCase(),
          },
          spec:
            kind === "Subscription"
              ? {
                  source: { type: "auto", url: "" },
                  refresh: {
                    intervalSeconds: 3600,
                    timeoutSeconds: 30,
                    maxAttempts: 3,
                    backoffSeconds: 5,
                  },
                }
              : kind === "Egress"
                ? {
                    endpoints: [{ host: "", port: 443 }],
                    publicKey: "",
                    capabilities: { tcp: true, udp: true },
                    pathPool: { minUsablePaths: 1, targetUsablePaths: 2 },
                    transit: { require: { capabilities: ["tcp"] } },
                    trafficPolicyRef: "default",
                  }
                : { protocol: "socks5", host: "", port: 1080, weight: 1 },
        }
      : rows[selected];
  const verb = selected === undefined ? t("Add", "添加") : t("Edit", "编辑");
  const title =
    kind === "Subscription"
      ? t(verb + " subscription", verb + "订阅")
      : kind === "Egress"
        ? `${verb} Egress`
        : `${verb} ${t("manual node", "手动节点")}`;
  const panel = section(title),
    form = document.createElement("form");
  form.className = "resource-form";
  const input = (label: string, value: string, type = "text") => {
    const wrap = node("label", label),
      field = document.createElement("input");
    field.type = type;
    field.value = value;
    field.required = true;
    field.autocomplete = "off";
    wrap.append(field);
    form.append(wrap);
    return field;
  };
  const isProvider = kind === "Subscription";
  const ns = resource.metadata.namespace ?? "default";
  const peers = rows.filter(
    (row, i) =>
      i !== selected &&
      row.kind === kind &&
      (row.metadata.namespace ?? "default") === ns,
  );
  const occupied = new Set(peers.map((row) => row.metadata.name));
  const displayNames = new Set(
    peers.map((row) => row.desktopDisplayName ?? row.metadata.name),
  );
  if (kind !== "Egress" && selected === undefined) {
    let n = 1;
    while (
      occupied.has(resource.metadata.name) ||
      displayNames.has(resource.metadata.name)
    )
      resource.metadata.name = kind.toLowerCase() + "-" + ++n;
  }
  const egressId =
    kind === "Egress"
      ? input("Egress ID", selected === undefined ? "" : resource.metadata.name)
      : undefined;
  if (egressId) {
    egressId.readOnly = selected !== undefined;
    egressId.oninput = () => {
      egressId.setCustomValidity("");
      name.setCustomValidity("");
    };
    form.append(
      node(
        "small",
        t(
          "Use the exact ID configured on the server.",
          "必须与服务器配置的 Egress ID 一致。",
        ),
      ),
    );
  }
  const name = input(
    egressId
      ? t("Local alias (optional)", "本地备注（可选）")
      : t("Name", "名称"),
    egressId ? (resource.desktopDisplayName ?? "") : resourceName(resource),
  );
  name.required = !egressId;
  name.oninput = () => name.setCustomValidity("");
  form.append(
    node(
      "small",
      t(
        "Chinese characters and spaces are supported. Renaming keeps the ID.",
        "支持中文和空格，改名不会改变资源 ID。",
      ),
    ),
  );
  let url: HTMLInputElement | undefined,
    interval: HTMLInputElement | undefined,
    timeout: HTMLInputElement | undefined,
    attempts: HTMLInputElement | undefined,
    backoff: HTMLInputElement | undefined,
    host: HTMLInputElement | undefined,
    port: HTMLInputElement | undefined,
    key: HTMLInputElement | undefined;
  if (kind === "Subscription") {
    const keep = resource.spec.source?.url === "<keep-private>";
    url = input(
      t("Subscription URL", "订阅地址"),
      keep ? "" : String(resource.spec.source?.url || ""),
      "password",
    );
    url.inputMode = "url";
    url.spellcheck = false;
    url.oninput = () => url!.setCustomValidity("");
    const reveal = node("input");
    reveal.type = "checkbox";
    reveal.onchange = () => {
      url!.type = reveal.checked ? "text" : "password";
    };
    const show = node("label", t("Show subscription URL", "显示订阅地址"));
    show.prepend(reveal);
    form.append(show);
    if (keep) {
      url.required = false;
      url.placeholder = t(
        "Leave blank to keep the saved URL",
        "留空保留原订阅地址",
      );
    }
    form.append(
      node(
        "small",
        t(
          "Saving a new URL fetches nodes and stores a private cache in this directory.",
          "保存新地址后会自动获取节点，并在此目录保存私有缓存。",
        ),
      ),
    );
    const refresh = resource.spec.refresh || {};
    interval = input(
      t("Refresh interval (seconds)", "刷新间隔（秒）"),
      String(refresh.intervalSeconds || 3600),
      "number",
    );
    timeout = input(
      t("Timeout (seconds)", "超时（秒）"),
      String(refresh.timeoutSeconds || 30),
      "number",
    );
    attempts = input(
      t("Maximum attempts", "最大尝试次数"),
      String(refresh.maxAttempts || 3),
      "number",
    );
    backoff = input(
      t("Backoff (seconds)", "退避（秒）"),
      String(refresh.backoffSeconds || 5),
      "number",
    );
    for (const [field, min, max] of [
      [interval, 60, 604800],
      [timeout, 1, 300],
      [attempts, 1, 10],
      [backoff, 1, 3600],
    ] as const) {
      field.min = String(min);
      field.max = String(max);
    }
  }
  if (kind === "Egress") {
    host = input(
      t("Server host", "服务器主机"),
      String(resource.spec.endpoints?.[0]?.host || resource.spec.host || ""),
    );
    port = input(
      t("Port", "端口"),
      String(resource.spec.endpoints?.[0]?.port || resource.spec.port || 443),
      "number",
    );
    key = input(
      t("Public key fingerprint", "公钥指纹"),
      String(resource.spec.publicKey || ""),
    );
  }
  if (kind === "TransitProxy" && resource.spec.protocol !== "direct") {
    host = input(t("Host", "主机"), String(resource.spec.host || ""));
    port = input(
      t("Port", "端口"),
      String(resource.spec.port || 1080),
      "number",
    );
  }
  form.append(
    p(
      t(
        "This form edits only the current resource. Routes and other resources stay unchanged.",
        "此表单只编辑当前资源，路由和其他资源保持不变。",
      ),
    ),
  );
  const cancel = button(t("Cancel", "取消"), () => {
    editing = false;
    void refresh();
  });
  cancel.type = "button";
  const submit = node(
    "button",
    m.owner === "desktop"
      ? t("Save and restart", "保存并重启")
      : t("Save", "保存"),
    "primary",
  );
  submit.type = "submit";
  form.append(actions(cancel, submit));
  form.onsubmit = async (event) => {
    event.preventDefault();
    if (egressId) {
      const id = egressId.value.trim();
      const problem = idProblem(id, occupied.has(id));
      if (problem) {
        egressId.setCustomValidity(problem);
        egressId.reportValidity();
        return;
      }
      resource.metadata.name = id;
    }
    const display =
      name.value.trim() || (egressId ? resource.metadata.name : "");
    const problem = nameProblem(display, displayNames.has(display));
    if (problem) {
      name.setCustomValidity(problem);
      name.reportValidity();
      return;
    }
    if (!egressId && selected === undefined)
      resource.metadata.name =
        validResourceId(display) && !occupied.has(display)
          ? display
          : (isProvider ? "sub-" : "node-") + crypto.randomUUID();
    if (display !== resource.metadata.name || resource.desktopDisplayName)
      resource.desktopDisplayName = display;
    if (isProvider) {
      const address = url!.value.trim();
      try {
        if (address || url!.required) {
          const parsed = new URL(address);
          if (
            !["http:", "https:"].includes(parsed.protocol) ||
            parsed.username ||
            parsed.password
          )
            throw "invalid";
        }
      } catch {
        url!.setCustomValidity(
          t(
            "Use an HTTP or HTTPS URL without a username or password.",
            "请填写 HTTP 或 HTTPS 订阅地址，不能包含用户名或密码。",
          ),
        );
        url!.reportValidity();
        return;
      }
      resource.spec.source.url = address || "<keep-private>";
      if (selected !== undefined && !resource.spec.cache)
        resource.spec.cache = {
          path: crypto.randomUUID() + ".snapshot",
          maxAgeSeconds: 86400,
        };
      resource.spec.refresh = {
        ...resource.spec.refresh,
        intervalSeconds: Number(interval!.value),
        timeoutSeconds: Number(timeout!.value),
        maxAttempts: Number(attempts!.value),
        backoffSeconds: Number(backoff!.value),
      };
    }
    if (kind === "Egress") {
      const endpoint = { host: host!.value.trim(), port: Number(port!.value) };
      if (resource.spec.host) Object.assign(resource.spec, endpoint);
      else
        resource.spec.endpoints = [
          endpoint,
          ...(resource.spec.endpoints || []).slice(1),
        ];
      resource.spec.publicKey = key!.value.trim();
      if (
        !confirmAction(
          t(
            "Have you independently verified the server ID, endpoints and fingerprint?",
            "已通过可信渠道核对服务器 ID、端点和指纹？",
          ),
        )
      )
        return;
    }
    if (kind === "TransitProxy" && host) {
      resource.spec.host = host!.value.trim();
      resource.spec.port = Number(port!.value);
    }
    const candidate = [...rows];
    if (selected === undefined) {
      const local = rows.filter(
        (r) => (r.metadata.namespace ?? "default") === "default",
      );
      const policy = local.find((r) => r.kind === "TrafficPolicy");
      if (kind === "Egress" && policy)
        resource.spec.trafficPolicyRef = policy.metadata.name;
      if (kind === "Egress" && !policy) {
        candidate.push({
          apiVersion: "pathchord.io/v1",
          kind: "TrafficPolicy",
          metadata: { name: "default" },
          spec: { scheduler: "effectiveCapacityWeighted" },
        });
      }
      if (
        kind === "Egress" &&
        !local.some(
          (r) => r.kind === "TransitProxy" || r.kind === "Subscription",
        )
      ) {
        candidate.push({
          apiVersion: "pathchord.io/v1",
          kind: "TransitProxy",
          metadata: { name: "direct-path" },
          spec: { protocol: "direct" },
        });
      }
      candidate.push(resource);
    }
    if (form.inert) return;
    form.inert = true;
    try {
      const checked = await run<any>("checkProfile", {
        revision: original.revision,
        draft: candidate,
      });
      if (!form.isConnected) return;
      if (checked.error) throw checked.error;
      if (
        m.owner === "desktop" &&
        !confirmAction(
          t(
            "Restart Ingress and close active connections?",
            "重启 Ingress 并断开当前连接？",
          ),
        )
      )
        return;
      const revision = await run<string>("applyProfile", {
        revision: original.revision,
        yaml: checked.yaml,
        running: m.owner === "desktop",
      });
      editing = false;
      if (isProvider && m.owner === "none" && revision && resource.spec.enabled !== false &&
          (selected === undefined || url!.value.trim())) {
        await refreshStoppedProvider(revision, resourceId(resource.metadata), true);
        return;
      }
      await refresh();
      $("notice").textContent = t("Saved.", "已保存。");
    } catch (e) {
      error(e);
    } finally {
      form.inert = false;
    }
  };
  form.oninput = () => {
    editing = true;
  };
  panel.append(form);
  screen.replaceChildren(panel);
}
async function enrollment(m: Model, seq: number) {
  if (m.owner === "external") return;
  const panel = section(
    t("My device", "我的设备"),
    p(t("Reading public identity…", "正在读取公开身份…")),
  );
  screen.append(panel);
  let request: DeviceRequest | undefined;
  try {
    request = await deviceRequest(m);
  } catch {
    /* Keep import actions available for recovery. */
  }
  if (seq !== epoch) return;
  panel.lastChild?.remove();
  if (request) {
    const device = request;
    if (m.demo)
      panel.append(
        p(
          t(
            "Demo identity only. Do not authorize it on a real server.",
            "这是模拟设备，请勿在真实服务器上授权。",
          ),
        ),
      );
    const field = (label: string, value: string, action: string) =>
      group(
        "identity-field",
        group("identity-value", node("small", label), node("code", value)),
        button(action, () => copy(value)),
      );
    panel.append(
      field(
        t("Device ID", "设备 ID"),
        device.ingressId,
        t("Copy ID", "复制 ID"),
      ),
      field(
        t("Public key fingerprint", "公钥指纹"),
        device.publicKey,
        t("Copy fingerprint", "复制指纹"),
      ),
      actions(
        button(t("Copy request JSON", "复制登记请求 JSON"), () =>
          copy(device.json),
        ),
        button(t("Show request QR", "显示登记二维码"), () => identity(device)),
        button(t("Copy authorization command", "复制授权命令"), () =>
          copy(enrollmentCommand(device)),
        ),
      ),
      p(
        t(
          "Share only this public request. Verify the full fingerprint independently before granting access on Egress.",
          "仅分享公开登记请求。请管理员独立核验完整指纹后再在 Egress 上授权。",
        ),
      ),
      authorizationGuide(device),
    );
  } else panel.append(p(errorText("identity")));

  const card = button(t("Paste card or invitation", "粘贴连接卡或邀请"), () => {
    const field = node("input");
    field.type = "password";
    field.id = "pairing-input";
    field.autocomplete = "off";
    field.spellcheck = false;
    field.className = "private-input";
    field.setAttribute("aria-label", "JSON");
    field.placeholder = t("Paste JSON or a screenshot", "粘贴 JSON 或截图");
    review(
      t("Egress card or invitation", "Egress 连接卡或邀请"),
      group(
        "stack",
        p(
          t(
            "Keep invitations private. Clear your clipboard after pasting.",
            "请妥善保管邀请，粘贴后清空剪贴板。",
          ),
        ),
        field,
      ),
      t("Review", "核对"),
      () => {
        const text = field.value;
        field.value = "";
        return preview("card", { text });
      },
    );
    const clear = () => {
      field.value = "";
      dialog.close();
    };
    $("cancel").onclick = clear;
    dialog.oncancel = (event) => {
      event.preventDefault();
      clear();
    };
    field.focus();
  });
  const image = button(t("Open QR image", "打开二维码图片"), () =>
    preview("qr"),
  );
  const extra = [image];
  if (typeof navigator.mediaDevices?.getUserMedia === "function")
    extra.push(button(t("Scan with camera", "使用相机扫码"), camera));
  const more = node("details");
  more.append(
    node("summary", t("QR code options", "二维码选项")),
    p(
      t(
        "Open a PNG or JPEG with one QR code.",
        "打开只含一个二维码的 PNG 或 JPEG 图片。",
      ),
    ),
    actions(...extra),
  );
  screen.append(
    section(
      t("Add Egress", "添加 Egress"),
      actions(
        card,
        button(t("Enter manually", "手动填写"), () =>
          resourceEditor(m, "Egress"),
        ),
        button(t("Open card or invitation", "打开连接卡或邀请文件"), () =>
          preview("cardFile"),
        ),
      ),
      p(
        t(
          "You can also paste a QR screenshot here with Ctrl+V.",
          "也可以在此按 Ctrl+V 粘贴二维码截图。",
        ),
      ),
      more,
    ),
  );
  return request;
}
async function resources(
  m: Model,
  seq: number,
  kind: string,
  name: string,
  aliases?: Map<string, string>,
) {
  const panel = section(name, p(t("Loading…", "加载中…")));
  screen.append(panel);
  try {
    const list = await run<Rows>("inventory", { kind });
    if (seq !== epoch) return;
    panel.lastChild?.remove();
    if (kind === "nodes") return nodeList(panel, list, m, aliases);
    if (!list.items.length) panel.append(p(t("No records", "暂无记录")));
    for (const item of list.items) {
      const row = group(
        "line",
        node(
          "code",
          String(
            aliases?.get(String(item.id ?? item.egress_id)) ??
              m.displayNames?.["Egress/" + item.egress_id] ??
              item.name ??
              item.egress_id ??
              item.id ??
              item.connection_id ??
              "—",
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
            [
              m.displayNames?.["Listener/" + item.listener_id] ??
                item.listener_id,
              item.target_kind,
              item.opened_at,
              item.closed_at,
              item.close_reason,
              item.stream_id,
            ]
              .filter((v) => v != null)
              .join(" · "),
          ),
        );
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
async function rules(m: Model, _seq: number) {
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
  await openEditor(m, t("Routing", "路由"), true);
}
async function chooseDirectory(useDefault = false) {
  const next = await run<{
    path: string;
    running: boolean;
    token: string;
    new: boolean;
    device?: string;
    counts?: Record<string, number>;
  }>("pickDirectory", { default: useDefault });
  const body = group(
    "stack",
    node("code", next.path),
    ...(next.device && next.counts
      ? [
          node("code", t("Device ID", "设备 ID") + " · " + next.device),
          p([
            "Egress " + next.counts.egresses,
            t("Subscriptions ", "订阅 ") + next.counts.subscriptions,
            t("Manual nodes ", "手动节点 ") + next.counts.nodes,
            t("Routing rules ", "路由规则 ") + next.counts.rules,
          ].join(" · ")),
        ]
      : []),
    p(
      next.new
        ? t(
            "Initialize a private folder with a new device identity and direct routing.",
            "将初始化私有目录，生成新设备身份，默认直连。",
          )
        : t(
            "Use the identity, subscriptions and routes in this folder.",
            "使用此目录的设备身份、订阅和路由。",
          ),
    ),
    p(
      t(
        "Only open directories you trust. Remote management sessions will close.",
        "仅打开可信目录。远程管理连接将关闭。",
      ),
    ),
    p(
      next.running
        ? t(
            "Ingress will restart and close active connections. TUN capture needs fresh consent.",
            "Ingress 将自动重启并断开现有连接。TUN 接管需要重新授权。",
          )
        : t("The local service will stay stopped.", "本地服务将保持停止。"),
    ),
  );
  review(
    t("Switch directory?", "切换配置目录？"),
    body,
    next.running
      ? t("Switch and restart", "切换并重启")
      : t("Switch directory", "切换目录"),
    () =>
      perform(
        "switchDirectory",
        { token: next.token },
        t("Directory switched.", "已切换配置目录。"),
      ),
  );
}

async function configuration(m: Model, seq: number) {
  if (m.owner === "external") {
    screen.append(
      section(
        t("Independent Ingress", "独立 Ingress"),
        p(
          t(
            "Read-only connection. Detach before switching the local directory.",
            "当前为只读连接，断开管理连接后可切换本地目录。",
          ),
        ),
      ),
    );
    return;
  }
  const change = actions(
    button(t("Choose directory", "选择目录"), () => chooseDirectory(), true),
  );
  if (m.customDirectory)
    change.append(
      button(t("Use default directory", "使用默认目录"), () =>
        chooseDirectory(true),
      ),
    );
  const current = section(
    t("Configuration directory", "配置目录"),
    node("code", m.directory || "—", "directory-path"),
    p(
      t(
        "Each directory has its own device identity, subscriptions, routes and runtime data. A new device needs separate Egress approval.",
        "每个目录独立保存设备身份、订阅、路由和运行数据。新设备需要在 Egress 单独登记。",
      ),
    ),
    group(
      "line",
      node("span", t("Device ID", "设备 ID")),
      node("code", m.preferences.device),
    ),
    change,
  );
  const grid = group("resource-counts");
  const stats = section(
    t("Saved resources", "资源统计"),
    grid,
    p(
      t(
        "Counts include disabled rules and manually defined nodes. Subscription nodes appear under Nodes.",
        "规则含已停用项。节点仅统计手动定义的资源，订阅下发的节点可在「节点」查看。",
      ),
    ),
  );
  const label = t("Advanced settings", "高级设置");
  const local = {
    Listener: t("Listeners", "监听器"),
    DNSPolicy: t("DNS settings", "DNS 设置"),
    Tun: t("TUN adapter", "TUN 虚拟网卡"),
    TrafficPolicy: t("Path scheduling", "路径调度"),
  };
  function openLocal(kind: keyof typeof local) {
    return openEditor(m, local[kind], false, undefined, kind);
  }
  screen.append(
    current,
    stats,
    section(
      t("Local settings", "本地设置"),
      group("resource-counts local-settings", ...Object.entries(local)
        .filter(([kind]) => kind !== "Tun" || m.platform === "linux" || m.platform === "windows")
        .map(([kind, title]) => button(title, () => openLocal(kind as keyof typeof local)))),
    ),
    section(
      t("Full configuration", "完整配置"),
      p(t(
        "Edit resources and routing rules in one draft, or switch to YAML. Import a file to preview it before saving.",
        "在同一份草稿中编辑资源和路由规则，也可切换到 YAML。导入文件后可先预览再保存。",
      )),
      actions(
        button(label, () => openEditor(m, label, false)),
        button(t("Import YAML", "导入 YAML"), () => preview("import")),
      ),
    ),
  );
  const counts = await run<Record<string, number>>("directoryStats");
  if (seq !== epoch) return;
  for (const [key, name, target] of [
    ["egresses", "Egress", 1],
    ["subscriptions", t("Subscriptions", "订阅"), 6],
    ["nodes", t("Manual nodes", "手动节点"), 2],
    ["rules", t("Routing rules", "路由规则"), 3],
    ["listeners", t("Listeners", "监听器"), "Listener"],
    ["dns", t("DNS policies", "DNS 策略"), "DNSPolicy"],
  ] as const) {
    const tile = button("", () =>
      typeof target === "number"
        ? navigate(target)
        : openLocal(target),
    );
    tile.append(node("span", name), node("strong", String(counts[key] ?? "—")));
    grid.append(tile);
  }
}

function settings(m: Model) {
  if (m.owner !== "none") screen.append(syncSection(m.owner === "desktop"));
  function choice(
    name: string,
    values: string[],
    labels: string[],
    current: string,
  ) {
    const label = node("label", name),
      field = node("select");
    field.setAttribute("aria-label", name);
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
  auto.hidden = !!m.customDirectory;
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
  const mcp = section(
    t("Local MCP", "本地 MCP"),
    node("p", t(
      "Allow local agents running under your account to read Ingress health. Quitting the desktop ends access.",
      "允许以当前账户运行的本地 Agent 读取 Ingress 健康状态。退出桌面客户端后访问终止。",
    )),
    button(
      prefs.mcp ? t("Disable MCP", "禁用 MCP") : t("Enable MCP", "启用 MCP"),
      () => perform("setMcp", { enabled: !prefs.mcp }),
    ),
  );
  if (prefs.mcp && m.mcpConfig) {
    mcp.append(button(t("Copy MCP configuration", "复制 MCP 配置"),
      () => copy(JSON.stringify(m.mcpConfig, null, 2))));
  } else if (prefs.mcp) {
    mcp.append(node("p", t("MCP unavailable. Check the desktop installation.", "MCP 不可用，请检查桌面客户端安装。")));
  }
  if (prefs.mcp && m.management) mcp.append(
    p(m.management.local?.scopes.join(", ") ?? "status:read"),
    button(t("Local permissions","本地权限"),()=>chooseGrant(m.management!,true,access=>perform("localGrant",{access}))));
  screen.append(mcp);
  if (m.management) screen.append(managementSettings(m.management));
  if (m.directory) screen.append(remoteSettings(m));
  if (m.interfaces && m.owner !== "external") {
    const links = prefs.links;
    const modes = ["system", "cold", "hot", "aggregate"];
    const labels = zh
      ? ["系统默认", "冷备用", "热备用", "聚合"]
      : ["System", "Cold standby", "Hot standby", "Aggregate"];
    const mode = choice(
      t("Network mode", "网络模式"),
      modes,
      labels,
      links?.mode ?? "system",
    );
    const names = [
      ...new Set([
        "",
        ...m.interfaces,
        links?.primary ?? "",
        links?.secondary ?? "",
      ]),
    ];
    const selectLink = (label: string, current: string) =>
      choice(
        label,
        names,
        names.map((n) => n || "—"),
        current,
      );
    const first = selectLink(t("Primary", "主网卡"), links?.primary ?? ""),
      second = selectLink(t("Secondary", "备用网卡"), links?.secondary ?? "");
    const apply = button(t("Save network mode", "保存网络模式"), () => {
      const next =
        mode.field.value === "system"
          ? null
          : {
              mode: mode.field.value,
              primary: first.field.value,
              secondary: second.field.value,
            };
      if (next)
        review(
          t("Allow both interfaces?", "允许使用两张网卡？"),
          p(
            t(
              "Both interfaces may incur data charges. DNS uses the system resolver.",
              "两张网卡都可能产生流量费用。域名解析使用系统解析器。",
            ),
          ),
          t("Confirm", "确认"),
          () => perform("setLinks", { links: next }),
        );
      else void perform("setLinks", { links: null });
    });
    const update = () => {
      mode.field.disabled = m.owner !== "none";
      first.field.disabled = second.field.disabled =
        mode.field.disabled || mode.field.value === "system";
      apply.disabled =
        mode.field.disabled ||
        (!first.field.disabled &&
          (!first.field.value ||
            !second.field.value ||
            first.field.value === second.field.value));
    };
    mode.field.onchange = first.field.onchange = second.field.onchange = update;
    update();
    screen.append(
      section(
        t("Egress network selection", "Egress 网卡选择"),
        p(
          t(
            "Stop Ingress before changing source addresses. Aggregation requires multiple usable Paths.",
            "修改源地址前请停止 Ingress。聚合需要多条可用路径。",
          ),
        ),
        mode.label,
        first.label,
        second.label,
        p(t("Runtime", "运行状态") + " · " + (m.linkMode ?? "—")),
        apply,
      ),
    );
  }
  const version = document.documentElement.dataset.version;
  if (version)
    screen.append(section(t("About PathChord", "关于 PathChord"), p(version)));
  if (m.tray)
    screen.append(button(t("Hide in tray", "隐藏到托盘"), () => run("hide")));
}
async function refresh(background = false) {
  const seq = ++epoch;
  try {
    const next = await run<Model>("status");
    if (epoch !== seq) return;
    // Polling must not erase the reason a start or stop action failed.
    if (!background || model?.owner !== next.owner)
      $("notice").textContent = "";
    model = next;
    style();
    screen.replaceChildren();
    if (page === 0) {
      overview(next);
      chart(next);
    } else if (page === 1 || page === 6 || page === 2) {
      let aliases: Map<string, string> | undefined;
      if (next.owner !== "external") {
        const request = page === 1 ? await enrollment(next, seq) : undefined;
        if (seq !== epoch) return;
        aliases = await localResources(
          next,
          seq,
          page === 1 ? "Egress" : page === 6 ? "Subscription" : "TransitProxy",
          request,
        );
      }
      if (seq !== epoch) return;
      if (next.owner !== "none" && !next.unavailable) {
        if (page === 1 && next.owner === "external")
          await resources(
            next,
            seq,
            "sessions",
            t("Sessions", "会话"),
            aliases,
          );
        else if (page === 6)
          await resources(
            next,
            seq,
            "subscriptions",
            t("Provider status", "订阅状态"),
            aliases,
          );
        else if (page === 2)
          await resources(
            next,
            seq,
            "nodes",
            t("Transit nodes", "中转节点"),
            aliases,
          );
      } else if (next.owner === "external") screen.append(p(unknown()));
    } else if (page === 7) await configuration(next, seq);
    else if (page === 5) settings(next);
    else if (page === 3) await rules(next, seq);
    else if (next.owner === "none" || next.unavailable)
      screen.append(
        section(
          t("Service unavailable", "服务不可用"),
          button(t("Open overview", "打开概览"), () => navigate(0)),
        ),
      );
    else {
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
      chart(next);
      await liveFlows(seq);
      if (seq !== epoch) return;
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
        (editing && (editorDirty?.() ?? true)
          ? t(" Unsaved changes will be lost.", " 未保存的更改会丢失。")
          : ""),
    ),
    t("Quit", "退出"),
    () => perform("quit"),
  );
}
$("quit").onclick = quit;
$("refresh").onclick = () => (editing ? navigate(page) : void refresh());
style();
void window.__TAURI__.event.listen("directory-in-use", () => {
  $("notice").textContent = t("Quit PathChord before opening another directory.", "请先退出 PathChord，再打开另一个目录。");
});
void window.__TAURI__.event.listen("tray", ({ payload }) => {
  if (dialog.open) return;
  if (payload === "quit") quit();
  if (!editing && payload === "toggle") toggle();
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
    (page === 0 || page === 4) &&
    !screen.contains(document.activeElement)
  )
    void refresh(true);
}, 5000);
