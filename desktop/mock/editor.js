import { confirmAction, platform, node, group, actions, button, section, t, run, review, showDialog, errorText, } from "./app.js";
export function resourceName(row) {
    return typeof row.desktopDisplayName === "string"
        ? row.desktopDisplayName
        : String(row.metadata.name ?? "");
}
export function validResourceId(name) {
    return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(name);
}
export function nameProblem(value, duplicate) {
    if (!value.trim() ||
        /[\p{Cc}]/u.test(value) ||
        new TextEncoder().encode(value).length > 256)
        return t("Enter a name up to 256 UTF-8 bytes without control characters.", "名称不能为空，不能包含控制字符，最长 256 个 UTF-8 字节。");
    return duplicate
        ? t("A resource of this type already uses this name in this namespace.", "当前命名空间中已有同名的同类资源，请换一个名称。")
        : "";
}
export function idProblem(value, duplicate) {
    if (!validResourceId(value))
        return t("Use 1–63 lowercase letters (a–z), digits or hyphens. Start and end with a letter or digit.", "ID 限 1–63 个小写英文字母、数字或连字符，首尾不能是连字符。");
    return duplicate
        ? t("This resource ID is already in use.", "此资源 ID 已被占用。")
        : "";
}
// Templates seed common resources. Keep the complete resource tree, including
// optional fields unknown to the templates, when editing individual leaves.
function templates() {
    const presets = {};
    if (platform() === "linux" || platform() === "windows")
        presets.Tun = [
            t("TUN adapter", "TUN 虚拟网卡"),
            {
                type: "tun",
                platform: platform(),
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
function geoImport(site, revision, accept) {
    const repo = site ? "domain-list-community" : "geoip";
    const file = site ? "dlc.dat" : "geoip.dat";
    const source = node("select");
    const label = node("label", t("Download source", "下载源"));
    label.append(source);
    source.add(new Option("GitHub Releases", `https://github.com/v2fly/${repo}/releases/latest/download/${file}`));
    source.add(new Option("GitHub Raw", `https://raw.githubusercontent.com/v2fly/${repo}/release/${file}`));
    for (const [host, name] of [
        ["cdn", t("jsDelivr · Auto", "jsDelivr · 自动")],
        ["fastly", "jsDelivr · Fastly"],
        ["gcore", "jsDelivr · Gcore"],
        [
            "testingcf",
            t("jsDelivr · Cloudflare (testing)", "jsDelivr · Cloudflare（测试）"),
        ],
    ]) {
        source.add(new Option(name, `https://${host}.jsdelivr.net/gh/v2fly/${repo}@release/${file}`));
    }
    source.add(new Option(t("Custom HTTPS URL", "自定义 HTTPS 地址"), ""));
    const address = node("textarea");
    address.rows = 2;
    address.autocomplete = "off";
    address.spellcheck = false;
    address.placeholder = "https://…/" + file;
    address.setAttribute("aria-label", t("Download URL", "下载地址"));
    const hint = node("small", t("Use a trusted V2Fly database (.dat, up to 64 MiB). Only a local copy is used after review and save.", "请选择可信的 V2Fly 数据库（.dat，最大 64 MiB）。核对并保存后，分流只读取本地副本。"));
    const feedback = node("p");
    feedback.setAttribute("role", "alert");
    const local = button(t("Choose local file…", "选择本地文件…"), () => submit(true));
    const body = group("geo-import", label, address, hint, feedback, local);
    const download = t("Download", "下载");
    const ok = showDialog(site ? "GeoSite" : "GeoIP", body, download);
    const dialog = ok.closest("dialog");
    let custom = "";
    function showSource() {
        address.readOnly = !!source.value;
        address.value = source.value || custom;
        if (!source.value)
            address.focus();
        feedback.textContent = "";
    }
    source.onchange = showSource;
    address.oninput = () => {
        custom = address.value;
    };
    showSource();
    async function submit(fromFile) {
        if (ok.disabled || !dialog.open)
            return;
        const url = address.value.trim();
        if (!fromFile && (/\s/.test(url) || !/^https:\/\//i.test(url))) {
            feedback.textContent = errorText("geoUrl");
            address.focus();
            return;
        }
        source.disabled = address.disabled = local.disabled = ok.disabled = true;
        feedback.textContent = "";
        if (!fromFile)
            ok.textContent = t("Downloading…", "正在下载…");
        try {
            const path = fromFile
                ? await run("pickGeo", { site, revision })
                : await run("downloadGeo", { site, revision, url });
            if (!dialog.open || !body.isConnected)
                return;
            dialog.close();
            accept(path);
        }
        catch (reason) {
            if (reason !== "cancel")
                feedback.textContent = errorText(reason);
        }
        finally {
            if (body.isConnected) {
                source.disabled =
                    address.disabled =
                        local.disabled =
                            ok.disabled =
                                false;
                ok.textContent = download;
            }
        }
    }
    ok.onclick = () => submit(false);
    address.onkeydown = (event) => {
        if (event.key === "Enter" && !event.isComposing) {
            event.preventDefault();
            void submit(false);
        }
    };
    function cleanup() {
        // A previous dialog can dispatch its queued close event after this one opens.
        if (dialog.open && body.isConnected)
            return;
        dialog.removeEventListener("close", cleanup);
        address.value = custom = "";
        if (body.isConnected) {
            ok.onclick = null;
            body.remove();
        }
    }
    dialog.addEventListener("close", cleanup);
}
function processOptions(spec) {
    const options = actions(node("strong", t("Process data for routing", "分流采集")));
    for (const [key, title] of [
        ["executable", t("Executable path", "进程路径")],
        ["user", t("User", "用户")],
        ["group", t("Group", "用户组")],
    ]) {
        const label = node("label", title);
        const check = node("input");
        check.type = "checkbox";
        check.checked =
            spec.processMetadata?.[key] === true;
        check.onchange = () => {
            const next = { ...spec.processMetadata };
            if (check.checked)
                next[key] = true;
            else
                delete next[key];
            if (Object.values(next).some(Boolean))
                spec.processMetadata = next;
            else
                delete spec.processMetadata;
        };
        label.prepend(check);
        options.append(label);
    }
    return group("edit-field", options);
}
const matchKeys = [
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
];
function fieldLabels() {
    return {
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
        sessionReplicationBudgetBps: "会话复制预算（bps）",
        retransmissionReplication: "重传复制",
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
        select: "节点筛选条件",
        egressSelector: "Egress 筛选条件",
        mode: "路由模式",
    };
}
function routeSummary(row, lookup) {
    const { spec, kind } = row;
    const labels = fieldLabels();
    const conditions = Object.entries(spec.match || {}).map(([key, value]) => {
        const name = t(key, labels[key] ?? key);
        if (!Array.isArray(value) || !value.length || value.includes(""))
            return name + " " + t("(incomplete)", "（待填写）");
        const first = value
            .slice(0, 3)
            .map((v) => key === "listenerRefs"
            ? lookup("Listener", String(v), row)
            : String(v))
            .join(t(", ", "、"));
        return name + " " + first + (value.length > 3 ? " …" : "");
    });
    const traffic = kind === "FallbackPolicy"
        ? t("Unmatched traffic", "未匹配的流量")
        : spec.catchAll
            ? t("All traffic reaching this rule", "所有到达此规则的流量")
            : conditions.length
                ? conditions.join(t(" and ", " 且 "))
                : t("No conditions set", "待设置条件");
    const target = kind === "FallbackPolicy"
        ? spec.action === "direct"
            ? t("Direct", "直连")
            : t("Reject", "拒绝连接")
        : kind === "EgressRule"
            ? spec.mode === "none"
                ? t("Proxy rules", "代理路由")
                : spec.egressRef
                    ? lookup("Egress", String(spec.egressRef), row)
                    : t("Filtered Egress", "按条件选择 Egress")
            : spec.proxy === "direct"
                ? t("Direct", "直连")
                : typeof spec.select === "object" || spec.require
                    ? t("Filtered proxies", "按条件选择代理")
                    : t("Automatic proxy", "自动选择代理节点");
    return traffic + " → " + target;
}
function proxyDestination(spec, redraw) {
    const select = node("select");
    const direct = spec.proxy === "direct";
    const constrained = typeof spec.select === "object" ||
        (spec.require && Object.keys(spec.require).length > 0);
    select.add(new Option(t("Automatically select a proxy", "自动选择代理节点"), "any"));
    select.add(new Option(t("Connect directly", "直连"), "direct"));
    select.value = direct ? "direct" : "any";
    select.onchange = () => {
        if (select.value === "direct") {
            if (constrained &&
                !confirmAction(t("Switch to direct and remove the node filters?", "切换为直连并移除节点筛选条件？"))) {
                select.value = "any";
                return;
            }
            delete spec.select;
            delete spec.require;
            spec.proxy = "direct";
        }
        else {
            delete spec.proxy;
            spec.select = "any";
        }
        redraw();
    };
    const label = node("label", t("Connection method", "连接方式"));
    label.append(select);
    return group("edit-field route-target", label, node("small", direct
        ? t("Connect to the destination without a proxy.", "直接连接目标，不经过代理节点。")
        : t("Try the highest-scoring eligible node first. Nodes can come from subscriptions or manual entries.", "从符合条件的订阅节点和手动节点中，优先尝试评分最高的节点。")));
}
function fields(data, kind, redraw, path = "", references = {}, referenceText = (id) => id) {
    const box = group("edit-fields");
    const labels = fieldLabels();
    const entries = data;
    const ruleSpec = !path && (kind === "EgressRule" || kind === "ProxyRule");
    const matchBox = group("route-block", node("h4", t("Which traffic matches?", "匹配哪些流量")));
    const targetBox = group("route-block", node("h4", t("Where does it go?", "流量去向")));
    const orderBox = group("route-order");
    if (ruleSpec) {
        if (kind === "ProxyRule")
            targetBox.append(proxyDestination(entries, redraw));
        if (!entries.catchAll &&
            !Object.keys(entries.match || {}).length)
            matchBox.append(node("small", t("Add a condition or choose all traffic.", "请添加条件，或勾选匹配全部。")));
        else if (entries.catchAll)
            matchBox.append(node("small", t("Adding a condition narrows this rule.", "添加条件后，仅匹配符合条件的流量。")));
    }
    const order = ["type", "bind", "platform", "authentication"];
    const items = Object.entries(entries);
    if (ruleSpec &&
        !("catchAll" in entries) &&
        !Object.keys(entries.match || {}).length)
        items.push(["catchAll", false]);
    if (!path && kind === "TrafficPolicy") {
        for (const [key, fallback] of Object.entries({
            scheduler: "effectiveCapacityWeighted",
            sessionReplicationBudgetBps: 0,
            retransmissionReplication: "disabled",
        })) {
            if (!(key in entries))
                items.push([key, fallback]);
        }
    }
    if (!path && kind === "Listener") {
        const rank = (key) => order.includes(key) ? order.indexOf(key) : order.length;
        items.sort(([a], [b]) => rank(a) - rank(b));
    }
    for (const [key, value] of items) {
        if (!path && kind === "Listener" && key === "processMetadata")
            continue;
        if (ruleSpec &&
            kind === "ProxyRule" &&
            (key === "proxy" || (key === "select" && typeof value === "string")))
            continue;
        if (ruleSpec && key === "match" && value && !Object.keys(value).length)
            continue;
        if (ruleSpec &&
            key === "catchAll" &&
            entries.match &&
            Object.keys(entries.match).length)
            continue;
        const label = Array.isArray(data)
            ? `#${Number(key) + 1}`
            : t(key, Object.hasOwn(labels, key) ? labels[key] : key);
        const full = path ? path + "." + key : key;
        const wrap = group("edit-field");
        if (((kind === "Listener" && full === "protocols") ||
            full === "match.protocols") &&
            Array.isArray(value) &&
            value.every((p) => p === "tcp" || p === "udp")) {
            wrap.classList.add("wide");
            const protocols = actions(node("strong", label));
            for (const protocol of ["tcp", "udp"]) {
                const option = node("label", protocol.toUpperCase());
                const check = node("input");
                check.type = "checkbox";
                check.checked = value.includes(protocol);
                check.onchange = () => {
                    entries[key] = Array.from(protocols.querySelectorAll("input:checked"), (el) => el.value);
                };
                check.value = protocol;
                option.prepend(check);
                protocols.append(option);
            }
            wrap.append(protocols);
        }
        else if (full === "match.listenerRefs" &&
            Array.isArray(value) &&
            references[full]?.length) {
            const options = group("stack", node("strong", label));
            for (const id of new Set([
                ...references[full],
                ...value.map(String).filter(Boolean),
            ])) {
                const check = node("input");
                check.type = "checkbox";
                check.value = id;
                check.checked = value.includes(id);
                check.onchange = () => {
                    entries[key] = Array.from(options.querySelectorAll("input:checked"), (e) => e.value);
                };
                const option = node("label", referenceText(id, full));
                option.prepend(check);
                options.append(option);
            }
            wrap.append(options);
        }
        else if (path === "match" &&
            matchKeys.includes(key) &&
            Array.isArray(value) &&
            value.every((v) => (typeof v === "string" &&
                !/[\r\n]/.test(v) &&
                v !== "<keep-private>") ||
                typeof v === "number")) {
            const caption = node("label", label);
            const input = node("textarea");
            input.dataset.match = key;
            input.rows = Math.min(5, Math.max(1, value.length));
            input.spellcheck = false;
            input.value = value.join("\n");
            input.placeholder =
                key === "targetPorts"
                    ? "80, 443"
                    : t("One value per line", "每行一个值");
            input.oninput = () => {
                const parts = input.value
                    .split(key === "targetPorts" ? /[,，\n]/ : "\n")
                    .map((v) => v.trim())
                    .filter(Boolean);
                entries[key] =
                    key === "targetPorts"
                        ? parts.map((v) => (/^\d+$/.test(v) ? Number(v) : v))
                        : parts;
                input.rows = Math.min(5, Math.max(1, input.value.split("\n").length));
            };
            caption.append(input);
            wrap.append(caption);
        }
        else if (value !== null && typeof value === "object") {
            wrap.classList.add("wide");
            const nested = fields(value, kind, redraw, full, references, referenceText);
            if (ruleSpec && full === "match") {
                nested.prepend(node("small", t("Match all conditions. Enter alternatives on separate lines.", "同时满足所有条件。同一条件下每行一个备选值。")));
            }
            if (!(ruleSpec && full === "match"))
                wrap.append(node("strong", label));
            wrap.append(nested);
        }
        else {
            const targets = Object.hasOwn(references, full)
                ? references[full]
                : undefined;
            const sourceTypes = kind === "Subscription" && full === "source.type"
                ? [
                    "auto",
                    "clash",
                    "sip008",
                    "uri",
                    "sing_box",
                    "surge",
                    "quantumult",
                    "loon",
                ]
                : undefined;
            const choices = targets ??
                sourceTypes ??
                (full === "type" &&
                    kind === "Listener" &&
                    !["tun", "tproxy", "redirect"].includes(String(value))
                    ? ["mixed", "socks5", "http"]
                    : kind === "DNSPolicy" && full === "defaultRoute"
                        ? ["local", "transit", "egress", "blocked"]
                        : kind === "TrafficPolicy" && full === "retransmissionReplication"
                            ? ["disabled", "allowed"]
                            : full === "platform" && kind === "Listener"
                                ? ["any", "linux", "windows", "freebsd"]
                                : full === "action" && kind === "FallbackPolicy"
                                    ? ["direct", "reject"]
                                    : []);
            const control = targets || choices.length ? node("select") : node("input");
            if (control instanceof HTMLSelectElement) {
                control.setAttribute("aria-label", label);
                for (const item of new Set([...choices, String(value)])) {
                    const missing = targets && !targets.includes(item);
                    const title = missing
                        ? (item || t("Select a resource", "请选择资源")) +
                            t(" (missing)", "（未配置）")
                        : targets
                            ? referenceText(item, full)
                            : item;
                    control.add(new Option(sourceTypes && item === "auto"
                        ? t("Auto-detect", "自动识别")
                        : kind === "FallbackPolicy" && full === "action"
                            ? item === "direct"
                                ? t("Connect directly", "直连")
                                : t("Reject connection", "拒绝连接")
                            : title, item));
                }
            }
            else {
                if ((kind === "TrafficPolicy" && full === "scheduler") ||
                    (kind === "Listener" && full === "type"))
                    control.readOnly = true;
                control.autocomplete = "off";
                control.spellcheck = false;
                if (typeof value === "boolean") {
                    control.type = "checkbox";
                    control.checked = value;
                }
                else if (typeof value === "number") {
                    control.type = "number";
                    control.step = "any";
                    if (kind === "TrafficPolicy" && full === "sessionReplicationBudgetBps") {
                        control.min = "0";
                        control.max = "1000000000000";
                        control.step = "1";
                    }
                }
                else if (key === "url") {
                    control.type = "password";
                    control.placeholder =
                        value === "<keep-private>"
                            ? t("Keep stored URL", "保留已有地址")
                            : "https://…";
                }
                else if (value === null ||
                    value === "<keep-private>" ||
                    /[\r\n]/.test(String(value)))
                    control.readOnly = true;
            }
            control.value =
                value === null
                    ? "null"
                    : key === "url" && value === "<keep-private>"
                        ? ""
                        : String(value);
            control.oninput = () => {
                if (control instanceof HTMLInputElement &&
                    control.type === "checkbox") {
                    entries[key] = control.checked;
                    if (ruleSpec && full === "catchAll") {
                        if (control.checked)
                            delete entries.match;
                        redraw();
                    }
                }
                else if (typeof value === "number")
                    entries[key] = control.value === "" ? "" : Number(control.value);
                else
                    entries[key] =
                        key === "url" && !control.value && value === "<keep-private>"
                            ? value
                            : control.value;
            };
            if (full === "metadata.name")
                control.dataset.resourceName = "true";
            if (full === "metadata.namespace")
                control.onchange = redraw;
            const caption = node("label", full === "metadata.name" && kind === "Egress" ? "Egress ID" : label);
            caption.append(control);
            wrap.append(caption);
        }
        if (path === "match" && matchKeys.includes(key)) {
            wrap.classList.add("condition");
            const remove = button("×", () => {
                delete entries[key];
                redraw();
            });
            remove.title = t("Remove condition", "移除条件") + " · " + label;
            remove.setAttribute("aria-label", remove.title);
            wrap.append(remove);
        }
        if (Array.isArray(data))
            wrap.append(button(t("Remove item", "移除项"), () => {
                data.splice(Number(key), 1);
                redraw();
            }));
        if (ruleSpec) {
            if (key === "order")
                orderBox.append(wrap);
            else if (key === "catchAll" || key === "match")
                matchBox.append(wrap);
            else
                targetBox.append(wrap);
        }
        else
            box.append(wrap);
    }
    if (ruleSpec) {
        const match = node("select");
        match.setAttribute("aria-label", t("Match field", "匹配字段"));
        const existing = entries.match;
        match.add(new Option(t("+ Add condition", "＋ 添加条件"), ""));
        for (const key of matchKeys) {
            if (key !== "processExecutables" && existing?.[key] !== undefined)
                continue;
            match.add(new Option(t(key, labels[key]), key));
        }
        match.onchange = async () => {
            const key = match.value;
            match.value = "";
            if (!key)
                return;
            try {
                const executable = key === "processExecutables"
                    ? await run("pickProcess")
                    : undefined;
                if (!match.isConnected)
                    return;
                const spec = (entries.match ??= {});
                if (typeof spec !== "object" || Array.isArray(spec))
                    throw "invalid";
                const values = (spec[key] ??= []);
                if (!Array.isArray(values))
                    throw "invalid";
                values.push(executable ??
                    (key === "targetPorts" ? 443 : key === "protocols" ? "tcp" : ""));
                entries.catchAll = false;
                redraw();
                const field = document.querySelector(`.edit-detail textarea[data-match="${key}"]`);
                field?.focus({ preventScroll: true });
                field?.scrollIntoView({ block: "center" });
                if (key !== "processExecutables")
                    field?.select();
            }
            catch (reason) {
                if (reason !== "cancel")
                    match.setCustomValidity(errorText(reason));
                match.reportValidity();
                match.setCustomValidity("");
            }
        };
        matchBox.append(match);
        box.className = "route-sections";
        box.append(matchBox, targetBox, orderBox);
        orderBox.append(node("small", t("Lower numbers run first within the same rule type.", "同类规则中，顺序数字越小越先匹配。")));
        match.className = "add-condition";
    }
    if (!path && kind === "Listener")
        box.append(processOptions(entries));
    if (Array.isArray(data))
        box.append(button(t("Add item", "添加项"), () => {
            data.push(data.length
                ? structuredClone(data[data.length - 1])
                : path === "match.targetPorts"
                    ? 443
                    : path === "endpoints"
                        ? { host: "", port: 443 }
                        : "");
            redraw();
        }));
    return box;
}
function yamlInput(input) {
    const paint = node("pre");
    paint.setAttribute("aria-hidden", "true");
    input.spellcheck = false;
    input.wrap = "off";
    input.autocomplete = "off";
    input.setAttribute("aria-label", t("Settings YAML", "配置 YAML"));
    const sync = () => {
        paint.scrollTop = input.scrollTop;
        paint.scrollLeft = input.scrollLeft;
    };
    input.onscroll = sync;
    input.oninput = () => {
        const frag = document.createDocumentFragment();
        for (const line of input.value.split("\n")) {
            const key = line.match(/^(\s*(?:- )?[\w.-]+:)(?=\s|$)/)?.[0];
            if (key)
                frag.append(node("b", key), line.slice(key.length));
            else if (/^\s*(---|#)/.test(line))
                frag.append(node("i", line));
            else
                frag.append(line);
            frag.append("\n");
        }
        paint.replaceChildren(frag);
        sync();
    };
    input.dispatchEvent(new Event("input"));
    return group("yaml-input", paint, input);
}
function differences(old, next, path, out) {
    if (old === next)
        return;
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
            differences(Object.hasOwn(old, key) ? old[key] : undefined, Object.hasOwn(next, key) ? next[key] : undefined, `${path}.${key}`, out);
    }
    else {
        const show = (v) => v === undefined
            ? "—"
            : typeof v === "object" ||
                /url|options|annotations|token|password|secret|header/i.test(path)
                ? "•••"
                : String(v);
        out.push(`${path}   ${show(old)} → ${show(next)}`);
    }
}
function resourceKey(row) {
    return JSON.stringify([
        row.kind,
        row.metadata?.namespace ?? "default",
        row.metadata?.name,
    ]);
}
function profileChanges(before, after) {
    const original = new Map(before.map(row => [resourceKey(row), row]));
    const updated = new Map(after.map(row => [resourceKey(row), row]));
    const changes = [];
    for (const key of new Set([...original.keys(), ...updated.keys()])) {
        const row = updated.get(key) ?? original.get(key);
        const ns = row.metadata.namespace ?? "default";
        const path = ns === "default" ? row.kind : row.kind + "/" + ns;
        differences(original.get(key), updated.get(key), path + "/" + row.metadata.name, changes);
    }
    const retained = [...original.keys()].filter(key => updated.has(key));
    const reordered = [...updated.keys()].filter(key => original.has(key));
    if (retained.some((key, i) => key !== reordered[i]))
        changes.push(t("Resource order changed", "资源顺序已更改"));
    return changes;
}
export async function editProfile(name, running, close, saved, startOnRoutes = false, focus, selectKind) {
    const original = await run("openProfile");
    const revision = original.revision;
    const hits = running
        ? (await run("payload").catch(() => undefined))?.hits
        : undefined;
    let rows = structuredClone(original.rows), advanced = false, index = typeof focus === "number"
        ? focus
        : Math.max(0, rows.findIndex((r) => r.kind === selectKind));
    const routeKinds = new Set(["EgressRule", "ProxyRule", "FallbackPolicy"]);
    let routing = startOnRoutes;
    const selected = new Map();
    function goToStep(next) {
        if (rows[index] && routeKinds.has(rows[index].kind) === routing)
            selected.set(routing, resourceKey(rows[index]));
        routing = next;
        index = rows.findIndex((row) => resourceKey(row) === selected.get(next));
        draw();
        panel.scrollIntoView({ block: "start" });
    }
    const resources = button(t("1 · Resources", "1 · 准备资源"), () => goToStep(false));
    const routes = button(t("2 · Routing rules", "2 · 配置路由"), () => goToStep(true));
    const steps = group("editor-steps", resources, routes);
    const next = button(t("Next · Routing rules", "下一步 · 配置路由"), () => goToStep(true), true);
    const previous = button(t("Previous · Resources", "上一步 · 准备资源"), () => goToStep(false));
    function names(kind, namespace = "default") {
        return rows
            .filter((row) => row.kind === kind &&
            (row.metadata.namespace || "default") === namespace)
            .map((row) => String(row.metadata.name))
            .filter(Boolean);
    }
    function sameNamespace(a, b) {
        return ((a.metadata.namespace ?? "default") ===
            (b.metadata.namespace ?? "default"));
    }
    function lookup(kind, id, owner) {
        const match = rows.find((r) => r.kind === kind && r.metadata.name === id && sameNamespace(r, owner));
        return match ? resourceName(match) : id;
    }
    function validateNames() {
        const ids = new Set(), labels = new Set();
        for (const row of rows) {
            const key = [row.kind, row.metadata.namespace ?? "default"];
            const id = String(row.metadata.name ?? "");
            const label = resourceName(row);
            const identity = JSON.stringify([...key, id]), display = JSON.stringify([...key, label]);
            const issue = idProblem(id, ids.has(identity)) ||
                nameProblem(label, labels.has(display));
            if (issue)
                return row.kind + " · " + id + " · " + issue;
            ids.add(identity);
            labels.add(display);
        }
    }
    function savedResource(row) {
        return original.rows.find((r) => r.kind === row.kind &&
            r.metadata.name === row.metadata.name &&
            sameNamespace(r, row));
    }
    const input = node("textarea"), content = group("edit-content"), notice = node("p");
    notice.setAttribute("role", "alert");
    const save = button(t("Review changes", "核对修改"), () => convert("review"), true);
    const form = button(t("Visual editor", "可视化编辑"), () => convert("form"));
    const yaml = button(t("Advanced YAML", "高级 YAML"), () => convert("yaml"));
    const format = button(t("Format", "格式化"), () => convert("format"));
    const check = button(t("Validate", "校验"), () => convert("check"));
    const privateHint = node("small", t("Private fields use <keep-private>. Saving normalizes YAML and removes comments.", "受保护字段以 <keep-private> 代替。保存会规范化 YAML 并移除注释。"));
    const panel = section(name, ...(selectKind ? [] : [actions(form, yaml, format)]), privateHint, steps, content, notice, actions(...(startOnRoutes ? [] : [button(t("Exit editor", "退出编辑"), close)]), previous, check, save, next));
    if (startOnRoutes)
        yaml.textContent = t("Full settings YAML", "完整配置 YAML");
    panel.className = "profile-editor";
    panel.oninput = () => (notice.textContent = "");
    function draw() {
        notice.textContent = "";
        form.setAttribute("aria-pressed", String(!advanced));
        yaml.setAttribute("aria-pressed", String(advanced));
        form.disabled = !advanced;
        yaml.disabled = advanced;
        privateHint.hidden = !advanced;
        format.hidden = !advanced;
        steps.hidden = advanced || startOnRoutes || !!selectKind;
        next.hidden = advanced || routing || !!selectKind;
        previous.hidden = advanced || !routing || startOnRoutes;
        save.classList.toggle("primary", routing || advanced || !!selectKind);
        resources.setAttribute("aria-pressed", String(!routing));
        routes.setAttribute("aria-pressed", String(routing));
        if (advanced) {
            content.replaceChildren(yamlInput(input));
            return;
        }
        const kinds = templates();
        const singletonExists = (kind) => ["DNSPolicy", "NodeProbePolicy", "FallbackPolicy"].includes(kind) &&
            rows.some(row => row.kind === kind);
        const list = group("edit-list");
        const add = node("select");
        add.setAttribute("aria-label", routing ? t("Rule type", "规则类型") : t("Resource type", "资源类型"));
        add.add(new Option(routing
            ? t("+ Add rule", "＋ 添加规则")
            : t("+ Other resources", "＋ 其他资源"), ""));
        if (selectKind) {
            const options = selectKind === "Listener"
                ? ["Listener", "Tproxy", "Redirect"]
                : [selectKind];
            for (const kind of options) {
                if (singletonExists(kind))
                    continue;
                if (kinds[kind])
                    list.append(button(t("+ Add ", "＋ 添加") + kinds[kind][0], () => create(kind)));
            }
        }
        else if (!routing) {
            list.append(button(t("+ Add Egress", "＋ 添加 Egress"), () => create("Egress")), button(t("+ Add subscription", "＋ 添加订阅"), () => create("Subscription")));
        }
        for (const [kind, [label]] of Object.entries(kinds)) {
            if (routeKinds.has(kind) !== routing ||
                ["Subscription", "Egress"].includes(kind))
                continue;
            if (singletonExists(kind))
                continue;
            add.add(new Option(label, kind));
        }
        if (!selectKind)
            list.append(add);
        const visible = (r) => {
            if (!selectKind)
                return routeKinds.has(r.kind) === routing;
            if (selectKind === "Tun")
                return r.kind === "Listener" && r.spec.type === "tun";
            return r.kind === selectKind;
        };
        if (!rows[index] || !visible(rows[index]))
            index = rows.findIndex(visible);
        const rule = (r) => ["EgressRule", "ProxyRule"].includes(r.kind);
        function move(i, j) {
            const from = rows[i], to = rows[j];
            if (!from || !to || !rule(from) || !rule(to) || from.kind !== to.kind)
                return;
            const ordered = rows
                .filter((r) => r.kind === from.kind)
                .sort((a, b) => Number(a.spec.order) - Number(b.spec.order));
            const orders = ordered.map((r) => r.spec.order);
            const dest = ordered.indexOf(to);
            ordered.splice(ordered.indexOf(from), 1);
            ordered.splice(dest, 0, from);
            ordered.forEach((r, k) => (r.spec.order = orders[k]));
            rows = rows.map((r) => (r.kind === from.kind ? ordered.shift() : r));
            index = rows.indexOf(from);
            draw();
        }
        const entries = rows
            .map((row, i) => ({ row, i }))
            .filter(({ row }) => visible(row));
        if (routing) {
            const phase = ["EgressRule", "ProxyRule", "FallbackPolicy"];
            entries.sort((a, b) => phase.indexOf(a.row.kind) - phase.indexOf(b.row.kind) ||
                Number(a.row.spec.order) - Number(b.row.spec.order));
        }
        const summaries = new Map();
        const captions = new Map();
        function captionFor(row) {
            const title = selectKind === "Tun" ? name : Object.hasOwn(kinds, row.kind)
                ? kinds[row.kind][0]
                : row.kind;
            const priority = rule(row)
                ? " · " +
                    t("Order ", "顺序 ") +
                    row.spec.order +
                    (row.desktopDisabled ? t(" (off)", "（停用）") : "")
                : "";
            return title + " · " + resourceName(row) + priority;
        }
        entries.forEach(({ row, i }) => {
            const b = button("", () => {
                index = i;
                draw();
                revealRule();
            });
            const caption = node("span", captionFor(row));
            b.replaceChildren(caption);
            captions.set(row, caption);
            if (routing) {
                const summary = node("small", routeSummary(row, lookup), "route-list-summary");
                summaries.set(row, summary);
                b.append(summary);
            }
            b.setAttribute("aria-pressed", String(i === index));
            if (rule(row)) {
                b.draggable = true;
                b.ondragstart = (e) => e.dataTransfer?.setData("application/x-pathchord-rule", String(i));
                b.ondragover = (e) => e.preventDefault();
                b.ondrop = (e) => {
                    e.preventDefault();
                    const from = e.dataTransfer?.getData("application/x-pathchord-rule");
                    if (from)
                        move(Number(from), i);
                };
            }
            list.append(b);
        });
        if (!routing)
            for (const [kind, label] of [
                ["GeoSiteDatabase", "GeoSite"],
                ["GeoIpDatabase", "GeoIP"],
            ]) {
                add.add(new Option(t("Import / update ", "导入或更新 ") + label, kind));
            }
        add.onchange = () => {
            const kind = add.value;
            add.value = "";
            if (kind === "GeoSiteDatabase" || kind === "GeoIpDatabase") {
                const site = kind === "GeoSiteDatabase";
                geoImport(site, revision, (path) => {
                    if (!add.isConnected)
                        return;
                    index = rows.findIndex((r) => r.kind === kind);
                    if (index < 0)
                        index =
                            rows.push({
                                kind,
                                apiVersion: "pathchord.io/v1",
                                metadata: { name: site ? "sites" : "addresses" },
                                spec: { path },
                            }) - 1;
                    else
                        rows[index].spec.path = path;
                    draw();
                });
                return;
            }
            if (kind)
                create(kind);
        };
        function revealRule() {
            if (routing && matchMedia("(max-width: 850px)").matches)
                content
                    .querySelector(".route-detail")
                    ?.scrollIntoView({ block: "start" });
        }
        function create(kind) {
            const firstExit = rows.find((r) => r.kind === "Egress" && r.metadata.name);
            const namespace = kind === "EgressRule" && !names("Egress").length
                ? firstExit?.metadata.namespace
                : undefined;
            if (kind === "EgressRule" && !firstExit) {
                notice.textContent = t(startOnRoutes
                    ? "Add an Egress on the Egress page first."
                    : "Add a named Egress in Resources first.", startOnRoutes
                    ? "请先在 Egress 页添加服务器。"
                    : "请先在“准备资源”中添加并命名 Egress。");
                return;
            }
            let n = 1;
            let id = kind === "TrafficPolicy" ? "default" : kind.toLowerCase();
            while (rows.some((r) => r.metadata.name === id || resourceName(r) === id))
                id = kind.toLowerCase() + "-" + n++;
            const spec = structuredClone(kinds[kind][1]);
            if (kind === "EgressRule")
                spec.egressRef = names("Egress", namespace)[0];
            if (kind === "Egress") {
                if (!names("TrafficPolicy").length) {
                    rows.push({
                        kind: "TrafficPolicy",
                        apiVersion: "pathchord.io/v1",
                        metadata: { name: "default" },
                        spec: structuredClone(kinds.TrafficPolicy[1]),
                    });
                }
                spec.trafficPolicyRef = names("TrafficPolicy")[0];
            }
            if (kind.endsWith("Rule"))
                spec.order =
                    Math.max(0, ...rows.filter(rule).map((r) => Number(r.spec.order))) +
                        10;
            index =
                rows.push({
                    kind: ["Tun", "Tproxy", "Redirect"].includes(kind)
                        ? "Listener"
                        : kind,
                    apiVersion: "pathchord.io/v1",
                    metadata: namespace ? { name: id, namespace } : { name: id },
                    spec,
                }) - 1;
            draw();
            revealRule();
        }
        if (typeof focus === "string") {
            const kind = focus;
            focus = undefined;
            create(kind);
            return;
        }
        const row = rows[index];
        const detail = group("edit-detail");
        if (!row) {
            detail.append(node("p", selectKind ? t("No entries yet. Use Add to get started.", "暂无配置，请点击添加。") : routing
                ? t("Add a rule to choose where traffic goes, or configure the fallback.", "添加规则来选择流量去向，或设置兜底策略。")
                : t("Start with an Egress or a subscription. Add listeners and other resources as needed.", "先添加 Egress 或订阅，再按需配置监听器等资源。")));
        }
        else {
            detail.append(node("h3", selectKind ? name : Object.hasOwn(kinds, row.kind) ? kinds[row.kind][0] : row.kind));
            if (routing) {
                detail.classList.add("route-detail");
                const summary = node("div", routeSummary(row, lookup), "route-preview");
                summary.setAttribute("aria-live", "polite");
                detail.append(summary);
                detail.oninput = detail.onchange = () => {
                    const description = routeSummary(row, lookup);
                    summary.textContent = description;
                    summaries.get(row).textContent = description;
                };
            }
            if (rule(row)) {
                const ordered = rows
                    .filter((r) => r.kind === row.kind)
                    .sort((a, b) => Number(a.spec.order) - Number(b.spec.order));
                const pos = ordered.indexOf(row);
                const up = button(t("Up", "上移"), () => move(index, rows.indexOf(ordered[pos - 1]))), down = button(t("Down", "下移"), () => move(index, rows.indexOf(ordered[pos + 1])));
                up.disabled = pos <= 0;
                down.disabled = pos === ordered.length - 1;
                const copy = button(t("Duplicate", "复制规则"), () => {
                    const clone = structuredClone(row);
                    let n = 1;
                    do {
                        clone.metadata.name = "copy-" + n++;
                    } while (rows.some((r) => r.metadata.name === clone.metadata.name ||
                        resourceName(r) === clone.metadata.name));
                    delete clone.desktopDisplayName;
                    delete clone.metadata.annotations;
                    clone.spec.order =
                        Math.max(...rows.filter(rule).map((r) => Number(r.spec.order))) +
                            10;
                    clone.desktopDisabled = true;
                    index = rows.push(clone) - 1;
                    draw();
                });
                const enabled = node("input");
                enabled.type = "checkbox";
                enabled.checked = !row.desktopDisabled;
                enabled.onchange = () => {
                    if (enabled.checked)
                        delete row.desktopDisabled;
                    else
                        row.desktopDisabled = true;
                    draw();
                };
                const status = node("label", t("Rule enabled", "启用规则"));
                status.prepend(enabled);
                detail.append(group("edit-field", actions(status, ...(ordered.length > 1 ? [up, down] : []), copy)));
                if (hits) {
                    const ns = String(row.metadata.namespace ?? "default");
                    const key = ns === "default"
                        ? String(row.metadata.name)
                        : "@" +
                            new TextEncoder().encode(ns).length +
                            ":" +
                            ns +
                            "/" +
                            row.metadata.name;
                    detail.append(node("small", t("Matches since start", "启动后命中") +
                        " · " +
                        (hits[row.kind + "/" + key] ?? 0)));
                }
            }
            if (row.kind === "Listener" && row.spec.type === "tun")
                detail.append(node("p", t("Keep PathChord, 198.18.0.1/30 and MTU 1500. Choose system capture when starting. Changing a running capture restarts the adapter.", "保留 PathChord、198.18.0.1/30 和 MTU 1500。启动时可选择系统接管。修改运行中的接管配置会重启网卡。")));
            if (row.kind === "Listener" &&
                ["tproxy", "redirect"].includes(String(row.spec.type)))
                detail.append(node("p", t("Requires network privileges and OS routing. Windows TUN requires Wintun. Creating an adapter alone does not reroute applications.", "需要网络权限和系统路由。Windows TUN 还需要 Wintun。仅创建网卡不会接管应用流量。")));
            const metadata = fields(row.metadata, row.kind, draw, "metadata");
            const nameInput = metadata.querySelector("[data-resource-name]");
            if (!nameInput)
                throw "invalid";
            const isEgress = row.kind === "Egress";
            const originalRow = savedResource(row);
            const alias = isEgress ? node("input") : nameInput;
            const caption = captions.get(row);
            if (isEgress) {
                nameInput.readOnly = !!originalRow;
                nameInput.oninput = () => {
                    row.metadata.name = nameInput.value.trim();
                    nameInput.setCustomValidity(idProblem(row.metadata.name, false));
                    caption.textContent = captionFor(row);
                };
                const label = node("label", t("Local alias (optional)", "本地备注（可选）"));
                label.append(alias);
                metadata.append(group("edit-field", label));
            }
            alias.value = isEgress
                ? (row.desktopDisplayName ?? "")
                : resourceName(row);
            alias.oninput = () => {
                const display = alias.value.trim() || (isEgress ? String(row.metadata.name) : "");
                if (display === row.metadata.name && !originalRow?.desktopDisplayName)
                    delete row.desktopDisplayName;
                else
                    row.desktopDisplayName = display;
                const duplicate = rows.some((r) => r !== row &&
                    r.kind === row.kind &&
                    sameNamespace(r, row) &&
                    resourceName(r) === display);
                alias.setCustomValidity(nameProblem(display, duplicate));
                caption.textContent = captionFor(row);
            };
            const controls = fields(row.spec, row.kind, draw, "", rule(row)
                ? {
                    egressRef: names("Egress", row.metadata.namespace),
                    "match.listenerRefs": names("Listener", row.metadata.namespace),
                }
                : row.kind === "Egress"
                    ? {
                        trafficPolicyRef: names("TrafficPolicy", row.metadata.namespace),
                    }
                    : {}, (id, field) => lookup(field === "match.listenerRefs"
                ? "Listener"
                : field === "egressRef"
                    ? "Egress"
                    : "TrafficPolicy", id, row));
            if (rule(row)) {
                const order = controls.querySelector(".route-order");
                order.prepend(node("h4", t("Name and priority", "名称与优先级")), metadata);
                detail.append(controls);
            }
            else
                detail.append(metadata, controls);
            detail.append(button(routing
                ? t("Remove rule", "删除规则")
                : t("Remove resource", "删除资源"), () => {
                if (confirmAction(t("Remove from draft?", "从草稿中删除？"))) {
                    rows.splice(index, 1);
                    draw();
                }
            }));
        }
        if (row?.kind === "Egress") {
            detail
                .querySelector("h3")
                ?.after(node("p", t("Verify the endpoint and public key independently. The first Egress uses a default scheduling policy if none exists.", "请独立核验端点与公钥指纹。首次添加 Egress 时，若没有路径调度策略，会一并创建默认策略。")));
        }
        const hint = routing
            ? t("Egress rules run first. Proxy rules handle remaining traffic, then the fallback applies.", "先匹配 Egress 路由，剩余流量再匹配代理路由，最后执行兜底策略。")
            : t("Edit resources here. Switch to Routing rules to use them, or review and save this draft directly.", "可直接核对并保存资源修改，也可切换到「配置路由」继续编辑同一份草稿。");
        const summary = routing
            ? ["EgressRule", "ProxyRule"]
                .map((kind) => kinds[kind][0] +
                " " +
                rows.filter((row) => row.kind === kind).length)
                .join("   ·   ")
            : "";
        content.replaceChildren(...(summary ? [node("strong", summary, "resource-summary")] : []), ...(selectKind ? [] : [node("p", hint)]), group("edit-layout", list, detail));
    }
    async function convert(mode) {
        panel.inert = true;
        notice.textContent = "";
        try {
            const validate = mode === "review" || mode === "check";
            if (!advanced && validate) {
                const problem = validateNames();
                if (problem) {
                    notice.textContent = problem;
                    return;
                }
            }
            const draft = advanced ? input.value : rows;
            const view = await run(validate ? "checkProfile" : "parseProfile", validate ? { revision, draft } : { draft });
            if (!panel.isConnected)
                return;
            if (view.error) {
                if (view.location && advanced) {
                    const [line, col] = view.location;
                    notice.textContent = `YAML · ${line}:${col} · ${errorText(view.error)}`;
                    const start = input.value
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
                notice.textContent = t("Settings validated.", "配置校验通过。");
                return;
            }
            if (mode === "review") {
                const changes = profileChanges(original.rows, view.rows);
                if (!changes.length) {
                    notice.textContent = t("No changes.", "没有修改。");
                    return;
                }
                const body = group("stack", node("code", changes.join("\n")), node("p", running
                    ? t("Restarting local Ingress will interrupt connections.", "重启本地 Ingress 会中断现有连接。")
                    : t("Changes take effect on next start.", "下次启动时生效。")));
                for (const peer of view.peers)
                    body.append(node("strong", peer.name), node("p", peer.endpoints.join(" · ")), node("code", [peer.pin, peer.next].filter(Boolean).join("\n")));
                const ok = review(t("Review changes", "核对修改"), body, running
                    ? t("Save and restart", "保存并重启")
                    : t("Save settings", "保存配置"), async () => {
                    panel.inert = true;
                    try {
                        await run("applyProfile", { revision, yaml: view.yaml, running });
                        await saved();
                    }
                    catch (e) {
                        notice.textContent = errorText(e);
                    }
                    finally {
                        panel.inert = false;
                    }
                });
                if (view.peers.length) {
                    const label = node("label", t("I independently verified the IDs, addresses and fingerprints.", "我已通过可信渠道核对 ID、地址与指纹。"));
                    const verify = node("input");
                    verify.type = "checkbox";
                    ok.disabled = true;
                    verify.onchange = () => (ok.disabled = !verify.checked);
                    label.prepend(verify);
                    body.append(label);
                }
                return;
            }
            if (mode === "form" &&
                view.rows.some((r) => !r.metadata ||
                    typeof r.metadata.name !== "string" ||
                    !r.spec ||
                    typeof r.spec !== "object" ||
                    Array.isArray(r.spec)))
                throw "invalid";
            const current = rows[index] && resourceKey(rows[index]);
            rows = view.rows;
            index = rows.findIndex(row => resourceKey(row) === current);
            advanced = mode !== "form";
            input.defaultValue = input.value = view.yaml;
            draw();
        }
        catch (e) {
            notice.textContent = errorText(e);
        }
        finally {
            panel.inert = false;
        }
    }
    draw();
    return Object.assign(panel, {
        isDirty: () => JSON.stringify(rows) !== JSON.stringify(original.rows) ||
            (advanced && input.value !== input.defaultValue),
    });
}
