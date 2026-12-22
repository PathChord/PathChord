const rows = [
  {
    kind: "Listener",
    metadata: { name: "local-mixed" },
    spec: { type: "mixed", bind: "127.0.0.1:7890" },
  },
  {
    kind: "DNSPolicy",
    metadata: { name: "dns" },
    spec: { defaultRoute: "local" },
  },
  {
    kind: "TrafficPolicy",
    metadata: { name: "default" },
    spec: { scheduler: "effectiveCapacityWeighted" },
  },
  {
    kind: "TransitProxy",
    metadata: { name: "direct-path" },
    spec: { protocol: "direct" },
  },
  {
    kind: "Egress",
    metadata: { name: "tokyo" },
    spec: {
      endpoints: [{ host: "tokyo.example.net", port: 443 }],
      publicKey: "verified-server-fingerprint",
      pathPool: { minUsablePaths: 1, targetUsablePaths: 2 },
      trafficPolicyRef: "default",
    },
  },
  {
    kind: "EgressRule",
    metadata: { name: "tokyo-route" },
    spec: { order: 10, catchAll: true, egressRef: "tokyo" },
  },
  {
    kind: "Subscription",
    metadata: { name: "provider" },
    spec: {
      source: { type: "auto", url: "https://provider.example/subscription" },
      refresh: {
        intervalSeconds: 3600,
        timeoutSeconds: 30,
        maxAttempts: 3,
        backoffSeconds: 5,
      },
    },
  },
  {
    kind: "ProxyRule",
    metadata: { name: "ordinary-proxy" },
    spec: { order: 20, catchAll: true, select: "any" },
  },
];
// Offline fixture. No network listeners, credentials, filesystem or system changes.
rows.push({
  kind: "FallbackPolicy",
  metadata: { name: "fallback" },
  spec: { action: "direct" },
});
for (const row of rows) row.apiVersion = "pathchord.io/v1";
const provider = rows.find((r) => r.kind === "Subscription");
provider.spec.cache = { path: "provider.snapshot", maxAgeSeconds: 86400 };
const prefs = {
  device: "desktop-demo-a3f9",
  language: "zh",
  theme: "dark",
  login: false,
};
const management = {
  scopes: [
    "status:read",
    "metrics:read",
    "logs:read",
    "diagnostics:run",
    "listeners:write",
    "nodes:read",
    "nodes:write",
    "subscriptions:read",
    "subscriptions:write",
    "routing:read",
    "routing:write",
    "dns:read",
    "dns:write",
    "geodata:read",
    "geodata:write",
    "enrollment:read",
    "enrollment:write",
    "service:control",
    "system-proxy:write",
    "config:read",
    "config:apply",
    "config:rollback",
  ],
  local: null,
  reviews: [],
  conflict: false,
  pending: null,
};
let running = true,
  remote,
  certificate,
  revision = 1;
const updated = Date.now() - 120000;
const count = (...kinds) => rows.filter((r) => kinds.includes(r.kind)).length;
function view(draft) {
  const data =
    typeof draft === "string" ? JSON.parse(draft) : structuredClone(draft);
  return {
    revision: String(revision),
    rows: data,
    yaml: JSON.stringify(data, null, 2),
    peers: data
      .filter((r) => r.kind === "Egress")
      .map((r) => ({
        name: r.metadata.name,
        pin: r.spec.publicKey,
        endpoints: r.spec.endpoints.map((e) => e.host + ":" + e.port),
      })),
    cacheFiles: { "provider.snapshot": updated },
  };
}
function inventory(kind) {
  const providers = rows
    .filter((r) => r.kind === "Subscription")
    .map((r) => ({
      name: r.metadata.name,
      id: r.metadata.name,
      revision,
      state: "ready",
      last_refresh_at: updated,
    }));
  const nodes = providers.flatMap((p) =>
    ["东京", "香港", "新加坡"].map((name, i) => ({
      name,
      id: p.name + "-" + i,
      protocol: ["socks5", "https", "ss"][i],
      "observed.state": i === 2 ? "degraded" : "up",
      "observed.rtt_ms": 24 + i * 17,
      "source.subscription": p.name,
      eligible: true,
    })),
  );
  return {
    items:
      {
        nodes,
        subscriptions: providers,
        sessions: [
          {
            egress_id: "tokyo",
            freshness: "fresh",
            ready_paths: 2,
            state: "active",
          },
        ],
      }[kind] || [],
    more: false,
  };
}
async function invoke(_cmd, { action: a } = {}) {
  if (!a) throw "invalid";
  switch (a.type) {
    case "status":
      return structuredClone({
        owner: running ? "desktop" : "none",
        preferences: prefs,
        displayNames: Object.fromEntries(
          rows
            .filter((r) => r.desktopDisplayName)
            .map((r) => [r.kind + "/" + r.metadata.name, r.desktopDisplayName]),
        ),
        management,
        directory: "/home/demo/.local/share/pathchord/client",
        platform: "linux",
        ready: running,
        connected: running,
        paths: 2,
        sessions: 1,
        streams: 4,
        targets: 3,
        generation: revision,
        listeners: {
          items: [
            { bind: "127.0.0.1:7890", state: "available", kind: "mixed" },
          ],
        },
        mcpCertificateAvailable: !!certificate,
        remoteMcp: remote,
        mcpConfig: prefs.mcp
          ? { mcpServers: { pathchord: { command: "demo" } } }
          : null,
      });
    case "openProfile":
      return view(
        rows.map((r) =>
          r.kind === "Subscription"
            ? {
                ...r,
                spec: {
                  ...r.spec,
                  source: { ...r.spec.source, url: "<keep-private>" },
                },
              }
            : r,
        ),
      );
    case "checkProfile":
    case "parseProfile":
      return view(a.draft);
    case "applyProfile":
      if (a.revision !== String(revision)) throw "conflict";
      const draft = JSON.parse(a.yaml);
      for (const r of draft) {
        if (r.kind !== "Subscription" || r.spec.source.url !== "<keep-private>")
          continue;
        const original = rows.find(
          (old) =>
            old.kind === r.kind &&
            old.metadata.name === r.metadata.name &&
            old.metadata.namespace === r.metadata.namespace,
        );
        if (!original) throw "privateField";
        r.spec.source.url = original.spec.source.url;
      }
      rows.splice(0, rows.length, ...draft);
      for (const row of rows)
        if (row.kind === "Subscription")
          row.spec.cache ??= {
            path: "demo-" + revision + ".snapshot",
            maxAgeSeconds: 86400,
          };
      revision++;
      return;
    case "directoryStats":
      return {
        egresses: count("Egress"),
        nodes: count("TransitProxy"),
        subscriptions: count("Subscription"),
        listeners: count("Listener"),
        dns: count("DNSPolicy"),
        rules: count("ProxyRule", "EgressRule"),
      };
    case "inventory":
      return inventory(a.kind);
    case "payload":
      return { items: [], hits: {} };
    case "start":
    case "stop":
      running = a.type === "start";
      return;
    case "setMcp":
      prefs.mcp = a.enabled;
      if (!a.enabled) management.local = null;
      return;
    case "mcpEvents":
      return { events: [] };
    case "localGrant":
      if (!prefs.mcp || !a.access.scopes.includes("status:read"))
        throw "denied";
      management.local = structuredClone(a.access);
      return;
    case "generateMcpCertificate":
    case "remoteMcp":
      if (a.address)
        certificate =
          "-----BEGIN CERTIFICATE-----\nDEMO ONLY · 模拟证书，不可用于真实连接\n-----END CERTIFICATE-----";
      if (a.type === "generateMcpCertificate") return;
      remote = a.address
        ? {
            url: "https://" + a.address + "/mcp",
            running: true,
            clients: [],
            certificateUntil: Date.now() + 31536000000,
          }
        : null;
      return;
    case "mcpCertificate":
      return certificate;
    case "exportMcpCertificate": {
      const link = document.createElement("a");
      link.download = "pathchord-demo.pem";
      link.href = URL.createObjectURL(new Blob([certificate]));
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      return;
    }
    case "issueMcp":
      remote.clients = [
        { id: "demo", expires: Date.now() / 1000 + 3600, write: a.write },
      ];
      return { token: "demo-only" };
    case "revokeMcp":
      remote.clients = [];
      return;
    case "preferences":
      Object.assign(prefs, a);
      return;
    case "publicRequest":
      return JSON.stringify({
        kind: "request",
        ingressId: prefs.device,
        publicKey: "local-fingerprint",
      });
    case "identity":
      return { request: "demo", matrix: [[false]] };
    case "pickDirectory":
      return { path: "/home/demo/work", token: "mock", running, new: true };
    case "refresh":
    case "probe":
      return;
    default:
      throw "denied";
  }
}
window.__TAURI__ = { core: { invoke }, event: { listen: async () => {} } };
