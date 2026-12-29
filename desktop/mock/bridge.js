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
        paths: [24, 37].map((rtt_ms, i) => ({
          egress_id: "tokyo",
          session_id: "demo-session",
          path_id: "demo-" + i,
          rtt_ms,
          state: "active",
          freshness: "fresh",
        })),
        sessions: [
          {
            egress_id: "tokyo",
            session_id: "demo-session",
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
        demo: true,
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
      return String(revision);
    case "subscriptionCache": {
      if (running || a.revision !== String(revision)) throw "conflict";
      if (a.refresh) return {};
      const items = inventory("nodes").items.map(node => ({
        id: node.id, name: node.name, protocol: node.protocol,
        "source.subscription": node["source.subscription"],
        "observed.state": "unknown",
      }));
      return { items, more: false, statuses: Object.fromEntries(
        items.map(node => [node["source.subscription"], "loaded"]),
      ) };
    }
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
            loopbackReadOnly: /^(127\.|\[::1\]:)/.test(a.address),
            running: true,
            clients: [],
            certificateUntil: Date.now() / 1000 + 31536000,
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
        { id: "demo", write: a.write, access: a.access },
      ];
      return { token: "demo-only" };
    case "revokeMcp":
      remote.clients = [];
      return;
    case "preferences":
      Object.assign(prefs, a);
      return;
    case "publicRequest":
      return demoRequest;
    case "identity":
      return {
        request: demoRequest,
        matrix: qrRows.map((row) => [...row].map((bit) => bit === "1")),
      };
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

// Public fixture only. The QR encodes the same synthetic request as Copy JSON.
const demoRequest =
  '{"v":1,"kind":"request","ingressId":"desktop-demo-a3f9","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE"}';
const qrRows = [
  "111111101111011000010100010110101000101111111",
  "100000101100011011011011001001100001001000001",
  "101110100010010011000010000001100001001011101",
  "101110101101111001111111010001110001101011101",
  "101110100110110110011111101100011011101011101",
  "100000100010010011111000111100110000001000001",
  "111111101010101010101010101010101010101111111",
  "000000001000001101111000111010001011000000000",
  "101101110000110011101111100111000101001001011",
  "111011010010110100110101110001110001100110101",
  "101001100010111101011101010101001010010010101",
  "001010001111001010110111010010011010011011001",
  "011001110001000001110000110001100011001000101",
  "001101010110011011101111001100001100001011001",
  "011101101011001010010001001010010001011011100",
  "110111010010011000010010000100111101100111101",
  "001010101100011100000001011101101101100001001",
  "101111011001111000110010100111011111010110011",
  "101100100100010100111110110001000100011111110",
  "111011010010010010011100001010001001001110011",
  "101011111101100011011111111010000110111111011",
  "001010001100000000101000110011101000100010111",
  "001010101001111101001010110111101100101011111",
  "010010001111110101011000110100000000100011001",
  "100011111001110000101111111000010001111111000",
  "101001010011000110010011111100011101111001110",
  "010011101011110011010100101010010000000001000",
  "101001011111100110011100100001111110010101101",
  "001011100101010001011001110100011111001111101",
  "001000011101011101111000000111001111000010110",
  "101001101111100011010100101100111010100111010",
  "000000001101011111110100101001000100100000011",
  "011110111010110011100110100110110110010010100",
  "110110011110110101101101010001100000001000101",
  "000010111000010100100001001001111001011100011",
  "011110001010001000111111001001010011011111010",
  "100110111111001010001111110001110000111110111",
  "000000001010011100111000101100011101100010010",
  "111111101111101011001010110100100010101010100",
  "100000101011111110111000110010100011100010110",
  "101110100010010111101111101100011010111111111",
  "101110101110001111011011010111011110011101001",
  "101110101101100011000001101001100111101000110",
  "100000100000100011100010111001000100001101001",
  "111111101111010101100110011110100010011110100",
];
