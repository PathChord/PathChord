//! Single-endpoint transport. Only a missing endpoint permits automatic discovery
//! to continue in the interactive desktop client.
use crate::{
    LOCAL_API_VERSION, LocalProtocolError, RequestEnvelope, ResponseEnvelope, read_object,
    write_object,
};
use std::{io, path::Path, time::Duration};

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("cannot connect: {0}")]
    Connect(#[source] io::Error),
    #[error("local control protocol failed: {0}")]
    Protocol(#[from] LocalProtocolError),
    #[error("local control request timed out")]
    Timeout,
    #[error("invalid local control response")]
    Mismatch,
}

#[cfg(any(unix, windows))]
pub async fn call_endpoint(
    socket: &Path,
    request: RequestEnvelope,
) -> Result<ResponseEnvelope, ClientError> {
    // WinINet notification and durable restore can outlast a normal status
    // read. Allow the server's full dispatch and reply budgets for these two
    // writes to avoid reporting an uncertain outcome during a valid commit.
    let budget = if cfg!(windows)
        && matches!(
            request.operation.as_str(),
            "system_proxy.enable" | "system_proxy.disable"
        ) {
        crate::local_server::CONTROL_DISPATCH_DEADLINE
            + crate::local_server::CONTROL_RESPONSE_WRITE_DEADLINE
    } else {
        Duration::from_secs(5)
    };
    tokio::time::timeout(budget, async {
        #[cfg(unix)]
        let mut stream = tokio::net::UnixStream::connect(socket)
            .await
            .map_err(ClientError::Connect)?;
        #[cfg(windows)]
        let mut stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(socket)
            .map_err(ClientError::Connect)?;
        write_object(&mut stream, &request).await?;
        let response: ResponseEnvelope = read_object(&mut stream).await?;
        if response.api_version != LOCAL_API_VERSION || response.request_id != request.request_id {
            return Err(ClientError::Mismatch);
        }
        Ok(response)
    })
    .await
    .map_err(|_| ClientError::Timeout)?
}

/// Evidence used by both interactive status and scriptable Ingress checks.
/// An idle listener can be ready with no live Egress.
#[derive(Debug, PartialEq, Eq)]
pub struct IngressHealth {
    pub active: Option<bool>,
    pub ready: Option<bool>,
    pub sessions: Option<u64>,
    pub paths: Option<u64>,
}

impl IngressHealth {
    pub fn read(status: &serde_json::Value) -> Self {
        let fresh = |path| status.pointer(path).and_then(|v| v.as_str()) == Some("fresh");
        let active = match status.pointer("/ingress/state").and_then(|v| v.as_str()) {
            Some("running") => Some(true),
            Some("stopped") => Some(false),
            _ => None,
        };
        let ready = fresh("/runtime_snapshot/listeners")
            .then(|| {
                let listeners = status
                    .pointer("/runtime_snapshot/listeners_ready")?
                    .as_bool()?;
                match status.pointer("/control_plane/state")?.as_str()? {
                    "running" => Some(listeners),
                    "degraded" | "stopped" => Some(false),
                    _ => None,
                }
            })
            .flatten();
        let current = fresh("/runtime_snapshot/data_plane");
        let count = |key: &str| current.then(|| status.get(key)?.as_u64()).flatten();
        Self {
            active,
            ready,
            sessions: count("sessions"),
            paths: count("ready_paths"),
        }
    }
    pub fn connected(&self) -> Option<bool> {
        if !self.active? {
            return Some(false);
        }
        Some(self.sessions? > 0 && self.paths? > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn listener_evidence_does_not_imply_a_route() {
        for (policy, sessions, paths, freshness, expected) in [
            ("direct", 0, 0, "fresh", Some(false)),
            ("transit", 0, 0, "fresh", Some(false)),
            ("mixed", 2, 1, "fresh", Some(true)),
            ("idle", 1, 0, "fresh", Some(false)),
            ("mixed", 2, 1, "stale", None),
            ("mixed", 2, 1, "unavailable", None),
        ] {
            let status = serde_json::json!({"ingress":{"state":"running"},"control_plane":{"state":"running"},
        "runtime_snapshot":{"listeners":"fresh","listeners_ready":true,"data_plane":freshness},
        "sessions":sessions,"ready_paths":paths});
            let health = IngressHealth::read(&status);
            assert_eq!(health.ready, Some(true), "{policy}");
            assert_eq!(health.connected(), expected, "{policy}");
        }
    }
}
