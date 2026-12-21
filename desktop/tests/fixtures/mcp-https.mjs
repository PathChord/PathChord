// Invoked with a temporary test CA and the bearer credential on stdin.
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const require = createRequire(process.env.PATHCHORD_MCP_SDK_ROOT + "/package.json");
const { Client } = require("@modelcontextprotocol/sdk/client/index.js");
const { StreamableHTTPClientTransport } = require("@modelcontextprotocol/sdk/client/streamableHttp.js");
const client = new Client({name: "https-test", version: "1"});
const transport = new StreamableHTTPClientTransport(new URL(process.argv[2]), {
  requestInit: {headers: {Authorization: "Bearer " + readFileSync(0, "utf8")}},
});
await client.connect(transport);
const { tools } = await client.listTools();
assert.deepEqual(tools.map((t) => t.name), ["get_status","get_capabilities","list_sessions","probe_nodes","set_node_preference",...(process.platform==="win32" ? ["get_system_proxy"] : [])]);
const status = await client.callTool({name: "get_status", arguments: {}});
assert.equal(status.structuredContent.owner, "desktop");
const probe = await client.callTool({name: "probe_nodes", arguments: {
  generation: status.structuredContent.generation, request_key:"sdk-probe"
}});
// The direct fixture intentionally has no configured probe policy.
assert.equal(probe.isError, true);
await client.close();
