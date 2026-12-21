//! The desktop owns discovery and dispatch. The stdio bridge has no direct
//! control capability and cannot select a profile or an Ingress endpoint.
mod issuer;
pub mod remote;
use crate::{Host, Result, service};
use pathchord_control::{
    ErrorBody, ErrorCode, GenerationExpectation, LOCAL_API_VERSION, LocalControlServer,
    RequestEnvelope, ResponseEnvelope,
};
use pathchord_core::management::ManagementDispatcher;
use serde_json::{Value, json};
use std::{
    path::PathBuf,
    sync::{Arc, Weak},
};
use tokio::sync::Mutex;

pub type Shared = Arc<Mutex<Host>>;
pub struct Server(tokio::task::JoinHandle<()>);
impl Drop for Server {
    fn drop(&mut self) {
        self.0.abort()
    }
}
struct DesktopDispatcher(Weak<Mutex<Host>>);

fn endpoint(h: &Host) -> PathBuf {
    #[cfg(unix)]
    return h.root.join("mcp.sock");
    #[cfg(windows)]
    return PathBuf::from(format!(r"\\.\pipe\pathchord-mcp-{}", h.prefs.device));
}

pub fn config(h: &Host) -> Result<Value> {
    let ctl = service::sidecar("pathchordctl")?;
    Ok(
        json!({"mcpServers":{"pathchord":{"command":ctl.get_program().to_str().ok_or("binary")?,"args":["mcp-stdio",endpoint(h)]}}}),
    )
}

pub fn start(shared: &Shared, host: &Host) -> Result<Server> {
    let server =
        LocalControlServer::bind(endpoint(host), DesktopDispatcher(Arc::downgrade(shared)))
            .map_err(|_| "control")?;
    Ok(Server(tokio::spawn(async move {
        let _ = server.run_concurrent(8).await;
    })))
}

#[async_trait::async_trait]
impl ManagementDispatcher for DesktopDispatcher {
    async fn dispatch(&mut self, r: RequestEnvelope) -> ResponseEnvelope {
        let generation = GenerationExpectation {
            scope: "observation".into(),
            value: 0,
        };
        if r.api_version == LOCAL_API_VERSION
            && r.operation == "mcp.request"
            && let Some(shared) = self.0.upgrade()
        {
            let mut host = shared.lock().await;
            if host.prefs.mcp && host.mcp.is_some() {
                let result = rpc(&mut host, &r.body, None).await;
                return ResponseEnvelope::success(r.request_id, generation, result);
            }
        }
        ResponseEnvelope::failure(
            r.request_id,
            generation,
            ErrorBody {
                code: ErrorCode::CapabilityDenied,
                message: "Desktop unavailable".into(),
                details: None,
            },
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tool {
    Status,
    Probe,
    Prefer,
}
impl Tool {
    const ALL: [Self; 3] = [Self::Status, Self::Probe, Self::Prefer];

    fn name(self) -> &'static str {
        match self {
            Self::Status => "get_status",
            Self::Probe => "probe_nodes",
            Self::Prefer => "set_node_preference",
        }
    }

    fn available(can_change_nodes: bool) -> impl Iterator<Item = Self> {
        Self::ALL
            .into_iter()
            .filter(move |tool| *tool == Self::Status || can_change_nodes)
    }

    fn resolve(params: &Value, can_change_nodes: bool) -> Option<Self> {
        Self::available(can_change_nodes).find(|tool| params["name"] == tool.name())
    }

    fn schema(self) -> Value {
        let name = self.name();
        let description = match self {
            Self::Status => {
                return json!({
                    "name":name,"description":"Read desktop ownership and current Ingress health. Null means unavailable.",
                    "inputSchema":{"type":"object","properties":{},"additionalProperties":false},
                    "outputSchema":{"type":"object","properties":{
                      "owner":{"type":"string","enum":["none","desktop","external"]},
                      "connected":{"type":["boolean","null"]},"ready":{"type":["boolean","null"]},
                      "sessions":{"type":["integer","null"]},"paths":{"type":["integer","null"]},
                      "generation":{"type":["integer","null"]}},
                      "required":["owner","connected","ready","sessions","paths","generation"],"additionalProperties":false},
                    "annotations":{"readOnlyHint":true}
                });
            }
            Self::Probe => "Run the configured node probes.",
            Self::Prefer => "Prefer an eligible ordinary proxy. Pass null to clear the preference.",
        };
        let mut schema = json!({
            "type":"object","properties":{
                "generation":{"type":"integer","minimum":0},
                "request_key":{"type":"string","pattern":"^[a-zA-Z0-9_-]{1,64}$"}
            },
            "required":["generation","request_key"],"additionalProperties":false
        });
        if self == Self::Prefer {
            schema["properties"]["node_id"] =
                json!({"type":["string","null"],"minLength":1,"maxLength":255});
            schema["required"] = json!(["generation", "request_key", "node_id"]);
        }
        json!({"name":name,"description":description,"inputSchema":schema,
            "outputSchema":{"type":"object","properties":{"accepted":{"type":"boolean"}},"required":["accepted"],"additionalProperties":false}})
    }
}

async fn rpc(host: &mut Host, request: &Value, node_client: Option<&str>) -> Value {
    let id = &request["id"];
    let error = |code: i32, message: &str| json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}});
    let params = &request["params"];
    let can_change_nodes = node_client.is_some() && host.owned.is_some();
    let tool = Tool::resolve(params, can_change_nodes);
    let result = match request["method"].as_str() {
        Some("initialize") => {
            let Some(version) = params["protocolVersion"].as_str() else {
                return error(-32602, "Missing protocol version");
            };
            let version = match version {
                "2025-03-26" | "2025-06-18" | "2025-11-25" => version,
                _ => "2025-11-25",
            };
            json!({"protocolVersion":version,"capabilities":{"tools":{}},"serverInfo":{"name":"pathchord","version":env!("CARGO_PKG_VERSION")}})
        }
        Some("ping") => json!({}),
        Some("tools/list") => {
            let tools: Vec<_> = Tool::available(can_change_nodes)
                .map(Tool::schema)
                .collect();
            json!({"tools":tools})
        }
        Some("tools/call") if matches!(tool, Some(Tool::Probe | Tool::Prefer)) => {
            use pathchord_control::management::Change;
            let Some(client) = node_client.filter(|_| host.owned.is_some()) else {
                return error(-32602, "Unknown tool");
            };
            let args = &params["arguments"];
            let (Some(generation), Some(key), Some(map)) = (
                args["generation"].as_u64(),
                args["request_key"].as_str(),
                args.as_object(),
            ) else {
                return error(-32602, "Missing arguments");
            };
            if key.is_empty()
                || key.len() > 64
                || !key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return error(-32602, "Invalid request key");
            }
            let change = match (tool, map.len(), args.get("node_id")) {
                (Some(Tool::Probe), 2, None) => Change::Probe,
                (Some(Tool::Prefer), 3, Some(Value::Null)) => Change::Prefer(None),
                (Some(Tool::Prefer), 3, Some(Value::String(id)))
                    if !id.is_empty() && id.len() <= 255 && !id.chars().any(char::is_control) =>
                {
                    Change::Prefer(Some(id))
                }
                _ => return error(-32602, "Invalid arguments"),
            };
            match host
                .delegated_node_action(client, key, change, generation)
                .await
            {
                Ok(()) => {
                    json!({"content":[{"type":"text","text":"Accepted"}],"structuredContent":{"accepted":true}})
                }
                Err(reason) => {
                    json!({"isError":true,"content":[{"type":"text","text":if reason=="conflict"{"Generation conflict"}else{"Action rejected"}}]})
                }
            }
        }
        Some("tools/call") => {
            if tool != Some(Tool::Status)
                || params.get("arguments").is_some_and(|v| v != &json!({}))
            {
                return error(-32602, "Unknown tool or invalid arguments");
            }
            match host.state().await {
                Ok(view) => {
                    let data = project(&view);
                    json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data})
                }
                Err(_) => {
                    json!({"isError":true,"content":[{"type":"text","text":"Status unavailable"}]})
                }
            }
        }
        _ => return error(-32601, "Method not found"),
    };
    json!({"jsonrpc":"2.0","id":id,"result":result})
}

fn project(view: &Value) -> Value {
    let owner = match view["owner"].as_str() {
        Some("desktop") => "desktop",
        Some("external") => "external",
        _ => "none",
    };
    json!({"owner":owner,"connected":view["connected"].as_bool(),"ready":view["ready"].as_bool(),
           "paths":view["paths"].as_u64(),"sessions":view["sessions"].as_u64(),"generation":view["generation"].as_u64()})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn status_never_forwards_untrusted_fields() {
        let view = json!({"owner":"secret","sessions":"secret","paths":2,"ready":{"value":"secret"},"preferences":{"private":"secret"},"endpoint":"secret"});
        assert_eq!(
            project(&view),
            json!({"owner":"none","sessions":null,"connected":null,"paths":2,"ready":null,"generation":null})
        );
    }

    #[test]
    #[ignore = "requires PATHCHORD_TEST_BIN_DIR, PATHCHORD_MCP_SDK_ROOT and an isolated account"]
    fn sdk_discovery_status_and_quit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let root =
                std::env::temp_dir().join(format!("mc-{:032x}", crate::random_id().unwrap()));
            let shared = Arc::new(Mutex::new(Host::open(root.clone()).unwrap()));
            let mut h = shared.lock().await;
            assert!(!h.prefs.mcp && h.mcp.is_none());
            let socket = endpoint(&h);
            let ping = || {
                pathchord_control::client::call_endpoint(
                    &socket,
                    pathchord_control::management::status("test", "ping".into()),
                )
            };
            assert!(ping().await.is_err());
            h.prefs.mcp = true;
            h.mcp = Some(start(&shared, &h).unwrap());
            let command = config(&h).unwrap()["mcpServers"]["pathchord"].to_string();
            drop(h);
            assert!(!ping().await.unwrap().ok);
            let marker = root.join("ready");
            let mut child = std::process::Command::new("node")
                .arg(concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/../tests/fixtures/mcp-sdk.mjs"
                ))
                .arg(command)
                .arg(&marker)
                .spawn()
                .unwrap();
            for _ in 0..200 {
                if marker.exists() || child.try_wait().unwrap().is_some() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            shared.lock().await.mcp = None;
            assert!(
                tokio::task::spawn_blocking(move || child.wait().unwrap())
                    .await
                    .unwrap()
                    .success()
            );
            assert!(marker.exists());
            assert!(ping().await.is_err());
            std::fs::remove_dir_all(root).unwrap();
        });
    }
}
