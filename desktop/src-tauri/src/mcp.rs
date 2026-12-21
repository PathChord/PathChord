//! The desktop owns discovery and dispatch. The stdio bridge has no direct
//! control capability. The host resolves targets and checks every grant.
pub mod catalog;
pub mod daemon;
mod issuer;
#[cfg(test)]
#[path = "mcp/tests.rs"]
mod management_tests;
pub mod operations;
pub mod recovery;
use catalog::{Access, Tool};
fn identifier() -> Result<String> {
    Ok(format!(
        "{:032x}",
        crate::random_id().map_err(|_| "storage")?
    ))
}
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
                let access = host
                    .management
                    .local
                    .clone()
                    .unwrap_or_else(|| Access::limited(false));
                let result = rpc(
                    &mut host,
                    &r.body,
                    "00000000000000000000000000000000",
                    &access,
                )
                .await;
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

async fn rpc(host: &mut Host, request: &Value, client: &str, access: &Access) -> Value {
    let id = &request["id"];
    let error = |code: i32, message: &str| json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}});
    let params = &request["params"];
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
            json!({"tools":Tool::available(host,access).map(Tool::schema).collect::<Vec<_>>()})
        }
        Some("tools/call") => {
            let Some(tool) = Tool::dispatch(host, access, client, params) else {
                return error(-32602, "Unknown tool");
            };
            let empty = json!({});
            let args = params.get("arguments").unwrap_or(&empty);
            if !tool.validate(args) {
                return error(-32602, "Invalid arguments");
            }
            let outcome = host.mcp_call(client, access, tool, args).await;
            if client == "00000000000000000000000000000000" {
                let _ = remote::audit(
                    host,
                    client,
                    tool.name,
                    if outcome.is_ok() { "ok" } else { "failed" },
                );
            }
            match outcome {
                Ok(data) => {
                    json!({"content":[{"type":"text","text":data.to_string()}],"structuredContent":data})
                }
                Err(reason) => json!({"isError":true,"content":[{"type":"text","text":match reason{
                    "conflict"=>"Generation conflict","denied"=>"Permission denied","recovery"=>"Recovery requires local attention","invalid"=>"Invalid configuration","restored"=>"Restored previous state",_=>"Action rejected"
                }}]}),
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
fn fixture(name: &str) -> PathBuf {
    std::env::var_os("PATHCHORD_TEST_FIXTURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../tests/fixtures"))
        .join(name)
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
            let export = config(&h).unwrap();
            let settings = &export["mcpServers"]["pathchord"];
            assert_eq!(settings.as_object().unwrap().len(), 2);
            assert!(std::path::Path::new(settings["command"].as_str().unwrap()).is_absolute());
            assert_eq!(settings["args"], json!(["mcp-stdio", socket]));
            let command = settings.to_string();
            assert!(crate::hide_on_close(true, true));
            assert!(!crate::hide_on_close(true, false));
            drop(h);
            assert!(!ping().await.unwrap().ok);
            let marker = root.join("ready");
            let mut child = std::process::Command::new("node")
                .arg(crate::mcp::fixture("mcp-sdk.mjs"))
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
