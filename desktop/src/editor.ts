import {
  platform,
  node,
  group,
  actions,
  button,
  section,
  t,
  run,
  review,
  errorText,
  type Preview,
} from "./app.js";

type Field = string | number | boolean | null | Fields | Field[];
type Fields = { [key: string]: Field };
type Resource = {
  kind: string;
  metadata: Fields;
  spec: Fields;
  apiVersion: string;
  desktopDisabled?: boolean;
};
type View = Pick<Preview, "revision" | "yaml" | "peers"> & {
  rows: Resource[];
  error?: string;
  location?: [number, number];
};

// Templates seed common resources. Keep the complete resource tree, including
// optional fields unknown to the templates, when editing individual leaves.
function templates(): Record<string, [string, Fields]> {
  const presets: Record<string, [string, Fields]> = {};
  if (platform() === "linux" || platform() === "windows")
    presets.Tun = [
      t("TUN adapter", "TUN 虚拟网卡"),
      {
        type: "tun",
        platform: platform()!,
        interface: "PathChord",
        address: "198.18.0.1/30",
        mtu: 1500,
        protocols: ["tcp", "udp"],
      },
    ];
  if (platform() === "linux") {
    presets.Tproxy = [
      "Linux TPROXY",
      {
        type: "tproxy",
        platform: "linux",
        bind: "127.0.0.1:15001",
        mark: 1,
        routeTable: 100,
        protocols: ["tcp", "udp"],
      },
    ];
    presets.Redirect = [
      "Linux REDIRECT",
      {
        type: "redirect",
        platform: "linux",
        bind: "127.0.0.1:15002",
        protocols: ["tcp"],
      },
    ];
  }
  return {
    ...presets,
    NodeProbePolicy: [
      t("Node probes", "节点探测"),
      {
        target: { host: "", port: 443 },
        intervalSeconds: 30,
        timeoutSeconds: 5,
        maxConcurrency: 8,
      },
    ],
    Listener: [
      t("Listeners", "入站监听"),
      {
        type: "mixed",
        bind: "127.0.0.1:7890",
        platform: "any",
        protocols: ["tcp", "udp"],
        authentication: "disabled",
      },
    ],
    DNSPolicy: [
      t("DNS settings", "DNS 设置"),
      { defaultRoute: "local", local: { servers: ["9.9.9.9:53"] } },
    ],
    Egress: [
      t("Egress and Paths", "Egress 与路径"),
      {
        endpoints: [{ host: "", port: 443 }],
        publicKey: "",
        capabilities: { tcp: true, udp: true },
        pathPool: { minUsablePaths: 1, targetUsablePaths: 2 },
        transit: { require: { capabilities: ["tcp"] } },
        trafficPolicyRef: "default",
      },
    ],
    TrafficPolicy: [
      t("Path scheduling", "路径调度"),
      { scheduler: "effectiveCapacityWeighted" },
    ],
    TransitProxy: [
      t("Transit proxies", "中转节点"),
      { protocol: "socks5", host: "", port: 1080, weight: 1 },
    ],
    Subscription: [
      t("Subscriptions", "订阅"),
      {
        source: { type: "auto", url: "" },
        refresh: {
          intervalSeconds: 3600,
          timeoutSeconds: 30,
          maxAttempts: 3,
          backoffSeconds: 5,
        },
      },
    ],
    EgressRule: [
      t("Egress rules", "Egress 路由"),
      { order: 10, catchAll: true, egressRef: "" },
    ],
    ProxyRule: [
      t("Proxy rules", "代理路由"),
      { order: 10, catchAll: true, select: "any" },
    ],
    FallbackPolicy: [t("Fallback", "兜底策略"), { action: "reject" }],
  };
}
function fields(
  data: Fields | Field[],
  kind: string,
  redraw: () => void,
  path = "",
): HTMLElement {
  const box = group("edit-fields");
  const labels: Record<string, string> = {
    name: "名称",
    match: "匹配条件",
    targetHosts: "目标主机",
    targetPorts: "目标端口",
    targetNetworks: "目标网段",
    sourceNetworks: "来源网段",
    listenerRefs: "监听器名称",
    flowTags: "流量标签",
    targetGeoSites: "GeoSite 集合",
    targetGeoIps: "GeoIP 集合",
    target: "探测目标",
    maxConcurrency: "最大并发",
    processExecutables: "进程路径",
    authenticationIdentities: "认证身份",
    cache: "缓存",
    path: "路径",
    maxAgeSeconds: "最长有效期（秒）",
    enabled: "启用",
    tags: "标签",
    type: "类型",
    bind: "监听地址与端口",
    protocols: "协议列表",
    authentication: "认证",
    platform: "平台",
    action: "操作",
    defaultRoute: "默认路由",
    servers: "服务器",
    local: "本地",
    publicKey: "公钥指纹",
    nextPublicKey: "后续指纹",
    host: "主机",
    port: "端口",
    endpoints: "端点",
    pathPool: "路径池",
    minUsablePaths: "最少可用路径",
    targetUsablePaths: "目标可用路径",
    transit: "中转",
    require: "要求",
    capabilities: "能力",
    trafficPolicyRef: "流量策略",
    scheduler: "调度器",
    protocol: "协议",
    weight: "权重",
    url: "订阅地址",
    source: "来源",
    refresh: "刷新",
    intervalSeconds: "间隔（秒）",
    timeoutSeconds: "超时（秒）",
    backoffSeconds: "退避（秒）",
    maxAttempts: "最大尝试次数",
    order: "顺序",
    egressRef: "Egress 名称",
    catchAll: "匹配全部",
    select: "选择方式",
  };
  const entries = data as Fields;
  const order = ["type", "bind", "platform", "authentication"];
  const items = Object.entries(entries);
  if (!path && kind === "Listener") {
    const rank = (key: string) =>
      order.includes(key) ? order.indexOf(key) : order.length;
    items.sort(([a], [b]) => rank(a) - rank(b));
  }
  for (const [key, value] of items) {
    const label = Array.isArray(data)
      ? `#${Number(key) + 1}`
      : t(key, Object.hasOwn(labels, key) ? labels[key] : key);
    const full = path ? path + "." + key : key;
    const wrap = group("edit-field");
    if (
      kind === "Listener" &&
      full === "protocols" &&
      Array.isArray(value) &&
      value.every((p) => p === "tcp" || p === "udp")
    ) {
      wrap.classList.add("wide");
      const protocols = actions(node("strong", label));
      for (const protocol of ["tcp", "udp"] as const) {
        const option = node("label", protocol.toUpperCase());
        const check = node("input");
        check.type = "checkbox";
        check.checked = value.includes(protocol);
        check.onchange = () => {
          entries[key] = Array.from(
            protocols.querySelectorAll("input:checked"),
            (el) => (el as HTMLInputElement).value,
          );
        };
        check.value = protocol;
        option.prepend(check);
        protocols.append(option);
      }
      wrap.append(protocols);
    } else if (value !== null && typeof value === "object") {
      wrap.classList.add("wide");
      wrap.append(node("strong", label), fields(value, kind, redraw, full));
    } else {
      const choices =
        full === "type" &&
        kind === "Listener" &&
        !["tun", "tproxy", "redirect"].includes(String(value))
          ? ["mixed", "socks5", "http"]
          : full === "platform" && kind === "Listener"
            ? ["any", "linux", "windows", "freebsd"]
            : full === "action" && kind === "FallbackPolicy"
              ? ["direct", "reject"]
              : [];
      const control = choices.length ? node("select") : node("input");
      if (control instanceof HTMLSelectElement) {
        for (const item of new Set([...choices, String(value)]))
          control.add(new Option(item, item));
      } else {
        control.autocomplete = "off";
        control.spellcheck = false;
        if (typeof value === "boolean") {
          control.type = "checkbox";
          control.checked = value;
        } else if (typeof value === "number") {
          control.type = "number";
          control.step = "any";
        } else if (key === "url") {
          control.type = "password";
          control.placeholder = t("Keep stored URL", "保留已有地址");
        } else if (
          value === null ||
          value === "<keep-private>" ||
          /[\r\n]/.test(String(value))
        )
          control.readOnly = true;
      }
      control.value =
        value === null
          ? "null"
          : key === "url" && value === "<keep-private>"
            ? ""
            : String(value);
      control.oninput = () => {
        if (control instanceof HTMLInputElement && control.type === "checkbox")
          entries[key] = control.checked;
        else if (typeof value === "number")
          entries[key] = control.value === "" ? "" : Number(control.value);
        else
          entries[key] =
            key === "url" && !control.value && value === "<keep-private>"
              ? value
              : control.value;
      };
      const caption = node("label", label);
      caption.append(control);
      wrap.append(caption);
    }
    if (Array.isArray(data))
      wrap.append(
        button(t("Remove item", "移除项"), () => {
          data.splice(Number(key), 1);
          redraw();
        }),
      );
    box.append(wrap);
  }
  if (!path && (kind === "EgressRule" || kind === "ProxyRule")) {
    const match = node("select");
    match.setAttribute("aria-label", t("Match field", "匹配字段"));
    for (const key of [
      "targetHosts",
      "targetGeoSites",
      "targetGeoIps",
      "targetPorts",
      "protocols",
      "targetNetworks",
      "sourceNetworks",
      "listenerRefs",
      "flowTags",
      "processExecutables",
      "authenticationIdentities",
    ]) {
      match.add(new Option(t(key, labels[key]), key));
    }
    box.append(
      actions(
        match,
        button(t("Add condition", "添加条件"), async () => {
          const executable =
            match.value === "processExecutables"
              ? await run<string>("pickProcess")
              : undefined;
          const spec = (entries.match ??= {});
          if (typeof spec !== "object" || Array.isArray(spec)) throw "invalid";
          const values = (spec[match.value] ??= []);
          if (!Array.isArray(values)) throw "invalid";
          values.push(
            executable ??
              (match.value === "targetPorts"
                ? 443
                : match.value === "protocols"
                  ? "tcp"
                  : ""),
          );
          entries.catchAll = false;
          redraw();
        }),
      ),
    );
  }
  if (Array.isArray(data))
    box.append(
      button(t("Add item", "添加项"), () => {
        data.push(
          data.length
            ? structuredClone(data[data.length - 1])
            : path === "match.targetPorts"
              ? 443
              : path === "endpoints"
                ? { host: "", port: 443 }
                : "",
        );
        redraw();
      }),
    );
  return box;
}

function yamlInput(input: HTMLTextAreaElement) {
  const paint = node("pre");
  paint.setAttribute("aria-hidden", "true");
  input.spellcheck = false;
  input.wrap = "off";
  input.autocomplete = "off";
  input.setAttribute("aria-label", t("Profile YAML", "配置 YAML"));
  const sync = () => {
    paint.scrollTop = input.scrollTop;
    paint.scrollLeft = input.scrollLeft;
  };
  input.onscroll = sync;
  input.oninput = () => {
    const frag = document.createDocumentFragment();
    for (const line of input.value.split("\n")) {
      const key = line.match(/^(\s*(?:- )?[\w.-]+:)(?=\s|$)/)?.[0];
      if (key) frag.append(node("b", key), line.slice(key.length));
      else if (/^\s*(---|#)/.test(line)) frag.append(node("i", line));
      else frag.append(line);
      frag.append("\n");
    }
    paint.replaceChildren(frag);
    sync();
  };
  input.dispatchEvent(new Event("input"));
  return group("yaml-input", paint, input);
}

function differences(
  old: Field | undefined,
  next: Field | undefined,
  path: string,
  out: string[],
) {
  if (old === next) return;
  if (old === undefined && next && typeof next === "object") {
    out.push("+ " + path);
    old = Array.isArray(next) ? [] : {};
  }
  if (next === undefined && old && typeof old === "object") {
    out.push("− " + path);
    next = Array.isArray(old) ? [] : {};
  }
  if (old && next && typeof old === "object" && typeof next === "object") {
    if (Array.isArray(old) !== Array.isArray(next))
      out.push(path + t(" · type changed", " · 类型已更改"));
    for (const key of new Set([...Object.keys(old), ...Object.keys(next)]))
      differences(
        Object.hasOwn(old, key) ? (old as Fields)[key] : undefined,
        Object.hasOwn(next, key) ? (next as Fields)[key] : undefined,
        `${path}.${key}`,
        out,
      );
  } else {
    const show = (v: Field | undefined) =>
      v === undefined
        ? "—"
        : typeof v === "object" ||
            /url|options|annotations|token|password|secret|header/i.test(path)
          ? "•••"
          : String(v);
    out.push(`${path}   ${show(old)} → ${show(next)}`);
  }
}
export async function editProfile(
  name: string,
  running: boolean,
  close: () => void,
  saved: () => Promise<void>,
  routesOnly = false,
) {
  const original = await run<View>("openProfile");
  const revision = original.revision;
  const hits = running
    ? (
        await run<{ hits: Record<string, number> }>("payload").catch(
          () => undefined,
        )
      )?.hits
    : undefined;
  let rows = structuredClone(original.rows),
    advanced = false,
    index = 0;
  const isRoute = (r: Resource) =>
    [
      "EgressRule",
      "ProxyRule",
      "FallbackPolicy",
      "GeoSiteDatabase",
      "GeoIpDatabase",
    ].includes(r.kind);
  if (routesOnly) index = rows.findIndex(isRoute);
  const input = node("textarea"),
    content = group("edit-content"),
    notice = node("p");
  notice.setAttribute("role", "alert");
  const save = button(
    t("Review changes", "核对修改"),
    () => convert("review"),
    true,
  );
  const form = button(t("Visual editor", "可视化编辑"), () => convert("form"));
  const yaml = button(t("Advanced YAML", "高级 YAML"), () => convert("yaml"));
  const format = button(t("Format", "格式化"), () => convert("format"));
  const check = button(t("Validate", "校验"), () => convert("check"));
  const panel = section(
    name,
    actions(form, yaml, format),
    node(
      "small",
      t(
        "Private fields use <keep-private>. Saving normalizes YAML and removes comments.",
        "受保护字段以 <keep-private> 代替。保存会规范化 YAML 并移除注释。",
      ),
    ),
    content,
    notice,
    actions(button(t("Back", "返回"), close), check, save),
  );
  if (routesOnly) yaml.textContent = t("Full profile YAML", "完整配置 YAML");
  panel.className = "profile-editor";
  panel.oninput = () => (notice.textContent = "");
  function draw() {
    notice.textContent = "";
    form.setAttribute("aria-pressed", String(!advanced));
    yaml.setAttribute("aria-pressed", String(advanced));
    form.disabled = !advanced;
    yaml.disabled = advanced;
    format.hidden = !advanced;
    if (advanced) {
      content.replaceChildren(yamlInput(input));
      return;
    }
    const kinds = templates();
    if (routesOnly)
      for (const k of Object.keys(kinds))
        if (!["EgressRule", "ProxyRule", "FallbackPolicy"].includes(k))
          delete kinds[k];
    const list = group("edit-list");
    const add = node("select");
    add.setAttribute("aria-label", t("Resource type", "资源类型"));
    for (const [kind, [label]] of Object.entries(kinds))
      add.add(new Option(label, kind));
    index = Math.max(0, Math.min(rows.length - 1, index));
    const rule = (r: Resource) => ["EgressRule", "ProxyRule"].includes(r.kind);
    function move(i: number, j: number) {
      const from = rows[i],
        to = rows[j];
      if (!from || !to || !rule(from) || !rule(to) || from.kind !== to.kind)
        return;
      const ordered = rows
        .filter((r) => r.kind === from.kind)
        .sort((a, b) => Number(a.spec.order) - Number(b.spec.order));
      const dest = ordered.indexOf(to);
      ordered.splice(ordered.indexOf(from), 1);
      ordered.splice(dest, 0, from);
      ordered.forEach((r, k) => (r.spec.order = (k + 1) * 10));
      rows = rows.map((r) => (r.kind === from.kind ? ordered.shift()! : r));
      index = rows.indexOf(from);
      draw();
    }
    if (routesOnly && (!rows[index] || !isRoute(rows[index])))
      index = rows.findIndex(isRoute);
    rows.forEach((row, i) => {
      if (routesOnly && !isRoute(row)) return;
      const b = button(
        (Object.hasOwn(kinds, row.kind) ? kinds[row.kind][0] : row.kind) +
          " · " +
          row.metadata.name +
          (rule(row)
            ? " · " +
              row.spec.order +
              (row.desktopDisabled ? t(" (off)", "（停用）") : "")
            : ""),
        () => {
          index = i;
          draw();
        },
      );
      b.setAttribute("aria-pressed", String(i === index));
      if (rule(row)) {
        b.draggable = true;
        b.ondragstart = (e) =>
          e.dataTransfer?.setData("application/x-pathchord-rule", String(i));
        b.ondragover = (e) => e.preventDefault();
        b.ondrop = (e) => {
          e.preventDefault();
          const from = e.dataTransfer?.getData("application/x-pathchord-rule");
          if (from) move(Number(from), i);
        };
      }
      list.append(b);
    });
    list.append(
      add,
      button(t("Add resource", "添加资源"), () => {
        const kind = add.value;
        let n = 1;
        let id = kind === "TrafficPolicy" ? "default" : kind.toLowerCase();
        while (rows.some((r) => r.metadata.name === id))
          id = kind.toLowerCase() + "-" + n++;
        const spec = structuredClone(kinds[kind][1]);
        if (kind === "EgressRule")
          spec.egressRef =
            rows.find((r) => r.kind === "Egress")?.metadata.name ?? "";
        if (kind === "Egress")
          spec.trafficPolicyRef =
            rows.find((r) => r.kind === "TrafficPolicy")?.metadata.name ??
            "default";
        if (kind.endsWith("Rule"))
          while (rows.some((r) => r.spec.order === spec.order))
            spec.order = Number(spec.order) + 10;
        index =
          rows.push({
            kind: ["Tun", "Tproxy", "Redirect"].includes(kind)
              ? "Listener"
              : kind,
            apiVersion: "pathchord.io/v1",
            metadata: { name: id },
            spec,
          }) - 1;
        draw();
      }),
    );
    for (const site of [true, false]) {
      const kind = site ? "GeoSiteDatabase" : "GeoIpDatabase";
      list.append(
        button(
          t("Import / update ", "导入或更新 ") + (site ? "GeoSite" : "GeoIP"),
          async () => {
            const path = await run<string>("pickGeo", { site, revision });
            index = rows.findIndex((r) => r.kind === kind);
            if (index < 0)
              index =
                rows.push({
                  kind,
                  apiVersion: "pathchord.io/v1",
                  metadata: { name: site ? "sites" : "addresses" },
                  spec: { path },
                }) - 1;
            else rows[index].spec.path = path;
            draw();
          },
        ),
      );
    }
    const row = rows[index];
    const detail = group("edit-detail");
    if (row) {
      detail.append(node("h3", row.kind));
      if (rule(row)) {
        const ordered = rows
          .filter((r) => r.kind === row.kind)
          .sort((a, b) => Number(a.spec.order) - Number(b.spec.order));
        const pos = ordered.indexOf(row);
        const up = button(t("Up", "上移"), () =>
            move(index, rows.indexOf(ordered[pos - 1])),
          ),
          down = button(t("Down", "下移"), () =>
            move(index, rows.indexOf(ordered[pos + 1])),
          );
        up.disabled = pos <= 0;
        down.disabled = pos === ordered.length - 1;
        const copy = button(t("Duplicate", "复制规则"), () => {
          const clone = structuredClone(row);
          let n = 1;
          do {
            clone.metadata.name = "copy-" + n++;
          } while (rows.some((r) => r.metadata.name === clone.metadata.name));
          clone.spec.order =
            Math.max(...ordered.map((r) => Number(r.spec.order))) + 10;
          clone.desktopDisabled = true;
          index = rows.push(clone) - 1;
          draw();
        });
        detail.append(
          actions(
            up,
            down,
            copy,
            button(
              row.desktopDisabled ? t("Enable", "启用") : t("Disable", "停用"),
              () => {
                if (row.desktopDisabled) delete row.desktopDisabled;
                else row.desktopDisabled = true;
                draw();
              },
            ),
          ),
        );
        if (hits) {
          const ns = String(row.metadata.namespace ?? "default");
          const key =
            ns === "default"
              ? String(row.metadata.name)
              : "@" +
                new TextEncoder().encode(ns).length +
                ":" +
                ns +
                "/" +
                row.metadata.name;
          detail.append(
            node(
              "small",
              t("Matches since start", "启动后命中") +
                " · " +
                (hits[row.kind + "/" + key] ?? 0),
            ),
          );
        }
      }
      if (row.kind === "Listener" && row.spec.type === "tun")
        detail.append(
          node(
            "p",
            t(
              "Keep PathChord, 198.18.0.1/30 and MTU 1500. Choose system capture when starting. Changing a running capture restarts the adapter.",
              "保留 PathChord、198.18.0.1/30 和 MTU 1500。启动时可选择系统接管。修改运行中的接管配置会重启网卡。",
            ),
          ),
        );
      if (
        row.kind === "Listener" &&
        ["tproxy", "redirect"].includes(String(row.spec.type))
      )
        detail.append(
          node(
            "p",
            t(
              "Requires network privileges and OS routing. Windows TUN requires Wintun. Creating an adapter alone does not reroute applications.",
              "需要网络权限和系统路由。Windows TUN 还需要 Wintun。仅创建网卡不会接管应用流量。",
            ),
          ),
        );
      if (row.kind === "Listener")
        detail.append(
          button(
            t("Collect executable for routing", "为分流采集进程路径"),
            () => {
              row.spec.processMetadata = {
                ...(row.spec.processMetadata as Fields),
                executable: true,
              };
              draw();
            },
          ),
        );
      detail.append(
        fields(row.metadata, row.kind, draw, "metadata"),
        fields(row.spec, row.kind, draw),
        button(t("Remove resource", "删除资源"), () => {
          if (confirm(t("Remove from draft?", "从草稿中删除？"))) {
            rows.splice(index, 1);
            draw();
          }
        }),
      );
    }
    content.replaceChildren(group("edit-layout", list, detail));
  }
  async function convert(
    mode: "form" | "yaml" | "format" | "review" | "check",
  ) {
    panel.inert = true;
    notice.textContent = "";
    try {
      const validate = mode === "review" || mode === "check";
      const draft = advanced ? input.value : rows;
      const view = await run<View>(
        validate ? "checkProfile" : "parseProfile",
        validate ? { revision, draft } : { draft },
      );
      if (!panel.isConnected) return;
      if (view.error) {
        if (view.location && advanced) {
          const [line, col] = view.location;
          notice.textContent = `YAML · ${line}:${col} · ${errorText(view.error)}`;
          const start =
            input.value
              .split("\n")
              .slice(0, line - 1)
              .reduce((n, s) => n + s.length + 1, 0) +
            col -
            1;
          panel.inert = false;
          input.focus();
          input.setSelectionRange(start, start + 1);
          input.scrollTop = Math.max(0, (line - 4) * 22.4);
          return;
        }
        throw view.error;
      }
      if (mode === "check") {
        notice.textContent = t("Profile validated.", "配置校验通过。");
        return;
      }
      if (mode === "review") {
        const changes: string[] = [];
        for (
          let i = 0;
          i < Math.max(original.rows.length, view.rows.length);
          i++
        ) {
          const item = view.rows[i] ?? original.rows[i];
          differences(
            original.rows[i],
            view.rows[i],
            `${item.kind}/${item.metadata.name}`,
            changes,
          );
        }
        if (!changes.length) {
          notice.textContent = t("No changes.", "没有修改。");
          return;
        }
        const body = group(
          "stack",
          node("code", changes.join("\n")),
          node(
            "p",
            running
              ? t(
                  "Restarting local Ingress will interrupt connections.",
                  "重启本地 Ingress 会中断现有连接。",
                )
              : t("Changes take effect on next start.", "下次启动时生效。"),
          ),
        );
        for (const peer of view.peers)
          body.append(
            node("strong", peer.name),
            node("p", peer.endpoints.join(" · ")),
            node("code", [peer.pin, peer.next].filter(Boolean).join("\n")),
          );
        const ok = review(
          t("Review changes", "核对修改"),
          body,
          running
            ? t("Save and restart", "保存并重启")
            : t("Save profile", "保存配置"),
          async () => {
            panel.inert = true;
            try {
              await run("applyProfile", { revision, yaml: view.yaml, running });
              await saved();
            } catch (e) {
              notice.textContent = errorText(e);
            } finally {
              panel.inert = false;
            }
          },
        );
        if (view.peers.length) {
          const label = node(
            "label",
            t(
              "I independently verified the IDs, addresses and fingerprints.",
              "我已通过可信渠道核对 ID、地址与指纹。",
            ),
          );
          const verify = node("input");
          verify.type = "checkbox";
          ok.disabled = true;
          verify.onchange = () => (ok.disabled = !verify.checked);
          label.prepend(verify);
          body.append(label);
        }
        return;
      }
      if (
        mode === "form" &&
        view.rows.some(
          (r) =>
            !r.metadata ||
            typeof r.metadata.name !== "string" ||
            !r.spec ||
            typeof r.spec !== "object" ||
            Array.isArray(r.spec),
        )
      )
        throw "invalid";
      rows = view.rows;
      advanced = mode !== "form";
      input.value = view.yaml;
      draw();
    } catch (e) {
      notice.textContent = errorText(e);
    } finally {
      panel.inert = false;
    }
  }
  draw();
  return panel;
}
