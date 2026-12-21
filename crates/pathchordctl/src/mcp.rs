//! Newline-delimited MCP stdio bridge. Every request goes back to the
//! desktop owner, including discovery. No fallback to an Ingress socket.
use super::{CliError, Path, Value, request_id};
use serde_json::json;
use std::io::{BufRead, Read, Write};

async fn exchange(socket: &Path, body: Value) -> Result<Value, CliError> {
    let mut req = pathchord_control::management::status("stdio", request_id()?);
    req.operation = "mcp.request".into();
    req.body = body;
    let response = pathchord_control::client::call_endpoint(socket, req)
        .await
        .map_err(|_| CliError::Config("Desktop MCP unavailable".into()))?;
    if !response.ok {
        return Err(CliError::Config("Desktop MCP disabled".into()));
    }
    response.result.ok_or(CliError::InvalidResponse)
}

pub async fn run(socket: &Path) -> Result<(), CliError> {
    // A blocking stdin read must not keep a launcher alive after desktop Quit.
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    std::thread::spawn(move || {
        let mut input = std::io::stdin().lock();
        loop {
            let mut line = Vec::new();
            match input.by_ref().take(65537).read_until(b'\n', &mut line) {
                Ok(1..=65536) => {
                    if tx.blocking_send(line).is_err() {
                        return;
                    }
                }
                _ => return,
            }
        }
    });
    let mut initialized = false;
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
    loop {
        let line = tokio::select! {
            _=interval.tick()=>{
                exchange(socket,json!({"jsonrpc":"2.0","id":0,"method":"ping"})).await?;
                continue
            },
            line=rx.recv()=>match line {Some(line)=>line,None=>return Ok(())},
        };
        let message = serde_json::from_slice::<Value>(&line);
        let reply = match message {
            Err(_) => {
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}})
            }
            Ok(value) => {
                let id = &value["id"];
                let error = |code: i32, message: &str| json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}});
                let method = value["method"].as_str().unwrap_or("");
                if value["jsonrpc"] != "2.0"
                    || method.is_empty()
                    || (value.get("id").is_some()
                        && !id.is_string()
                        && !id.is_i64()
                        && !id.is_u64())
                {
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}})
                } else if value.get("id").is_none() {
                    continue;
                } else if !initialized && method != "initialize" && method != "ping" {
                    error(-32600, "Initialize first")
                } else if initialized && method == "initialize" {
                    error(-32600, "Already initialized")
                } else {
                    let result = exchange(socket, value.clone()).await?;
                    if method == "initialize" && result.get("result").is_some() {
                        initialized = true
                    }
                    result
                }
            }
        };
        let mut output = std::io::stdout().lock();
        writeln!(output, "{reply}")
            .and_then(|_| output.flush())
            .map_err(|_| CliError::InvalidResponse)?;
    }
}

pub fn grant(root: &Path, mut scopes: Vec<String>) -> Result<(), CliError> {
    if !root.is_absolute() || !root.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(CliError::Config(
            "An absolute service directory is required".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if !root
            .metadata()
            .is_ok_and(|m| m.permissions().mode() & 0o077 == 0)
        {
            return Err(CliError::Config(
                "The service directory must be private".into(),
            ));
        }
    }
    if scopes
        .iter()
        .any(|s| !pathchord_control::management::MCP_SCOPES.contains(&s.as_str()))
    {
        return Err(CliError::Config("Unknown MCP permission".into()));
    }
    scopes.push("status:read".into());
    let id = request_id()?;
    let token = zeroize::Zeroizing::new(format!("pc1.{id}.{}{}", request_id()?, request_id()?));
    let verifier = orion::hazardous::hash::sha2::sha256::Sha256::digest(token.as_bytes())
        .map_err(|_| CliError::InvalidResponse)?;
    let expires = super::now_unix_ms() / 1000 + 3600;
    let grant = json!({"verifier":verifier.as_ref(),"expires":expires,"access":{"scopes":scopes}});
    super::write_json_file(&root.join(format!("mcp-grant-{id}.json")), &grant)
        .map_err(|_| CliError::Config("Could not store the MCP grant".into()))?;
    writeln!(
        std::io::stdout().lock(),
        "{}",
        json!({"id":id,"token":token.as_str(),"expires":expires})
    )
    .or_else(super::output_error)
}
