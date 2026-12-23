//! Process ownership is represented by a private child handle and stdin pipe.
//! An already-running service is always an independent, read-only attachment.
use crate::{Host, Result, profiles};
use pathchord_config::{Role, RoleLayout, SelectedSource, SourceOrigin};
use pathchord_control::{
    Actor, LOCAL_API_VERSION, RequestEnvelope,
    client::{ClientError, IngressHealth, call_endpoint},
    management::{self, Change, Target},
};
use serde_json::{Value, json};
use std::{
    io,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

pub fn sidecar(name: &str) -> Result<Command> {
    let mut path = std::env::current_exe().map_err(|_| "binary")?;
    // A desktop package can coexist with the independently installed role packages.
    let packaged = match name {
        "pathchordctl" => "pathchord-desktop-ctl",
        "pathchord-ingressd" => "pathchord-desktop-ingressd",
        _ => return Err("binary"),
    };
    #[cfg(test)]
    let packaged = if let Some(root) = std::env::var_os("PATHCHORD_TEST_BIN_DIR") {
        path = PathBuf::from(root).join("test");
        name
    } else {
        packaged
    };
    path.set_file_name(format!("{packaged}{}", std::env::consts::EXE_SUFFIX));
    // Portable archives keep the regular role filenames next to the GUI.
    if !path.is_file() {
        path.set_file_name(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    }
    if !path.is_file() {
        return Err("binary");
    }
    let mut cmd = Command::new(path);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    Ok(cmd)
}

pub fn read_subscription_cache(command: &mut Command) -> Result<Value> {
    let output = command.output().map_err(|_| "binary")?;
    if !output.status.success() {
        return Err("subscriptionCache");
    }
    serde_json::from_slice(&output.stdout).map_err(|_| "subscriptionCache")
}

async fn exchange(path: &Path, operation: &str, body: Value) -> Result<Option<Value>> {
    let id = crate::random_id().map_err(|_| "control")?;
    let request_id = format!("{id:032x}");
    let req = if operation == "status.get" {
        let mut req = management::status("desktop", request_id);
        req.actor.capabilities.push("metrics:read".into());
        req
    } else {
        let capability = match operation {
            "listeners.list" => "listeners:read",
            "nodes.list" => "nodes:read",
            "metrics.paths" | "payload.get" | "connections.list" | "metrics.snapshot" => {
                "metrics:read"
            }
            "sessions.list" | "subscriptions.list" | "system_proxy.get" => "status:read",
            _ => return Err("denied"),
        };
        RequestEnvelope {
            api_version: LOCAL_API_VERSION.into(),
            operation: operation.into(),
            request_id,
            actor: Actor {
                id: "desktop".into(),
                capabilities: vec![capability.into()],
            },
            expected_generation: None,
            body,
        }
    };
    send(path, req).await
}

async fn send(path: &Path, req: RequestEnvelope) -> Result<Option<Value>> {
    match call_endpoint(path, req).await {
        Ok(r) if r.ok => r.result.map(Some).ok_or("incompatible"),
        Ok(r) => Err(match r.error.map(|e| e.code) {
            Some(pathchord_control::ErrorCode::GenerationConflict) => "conflict",
            Some(pathchord_control::ErrorCode::CapabilityDenied) => "denied",
            _ => "control",
        }),
        Err(ClientError::Connect(e)) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(ClientError::Connect(e)) if e.kind() == io::ErrorKind::PermissionDenied => {
            Err("denied")
        }
        Err(ClientError::Timeout) => Err("timeout"),
        Err(_) => Err("incompatible"),
    }
}

async fn read(socket: &Path, op: &str) -> Result<Value> {
    exchange(socket, op, json!({})).await?.ok_or("missing")
}

async fn discover() -> Result<(Option<PathBuf>, PathBuf)> {
    let layout = RoleLayout::current(Role::Ingress).map_err(|_| "configuration")?;
    let selected = SelectedSource::resolve(&layout, None, None).map_err(|_| "configuration")?;
    let mut paths = layout.socket_candidates;
    let config = selected.path.clone();
    // Packaged Windows services always use the role pipe. Their ProgramData
    // resources are private even when the service is stopped or uninstalled.
    // Explicit sources still need validation, including custom endpoints.
    let explicit = selected.origin != SourceOrigin::AccountDefault;
    #[cfg(not(windows))]
    let packaged = false;
    #[cfg(windows)]
    let packaged = std::env::var_os("ProgramData")
        .is_some_and(|root| config == PathBuf::from(root).join("PathChord/config/ingress"));
    if explicit || (!packaged && config.try_exists().map_err(|_| "denied")?) {
        let source = selected.bind().await.map_err(|_| "configuration")?;
        let files = source.load().await.map_err(|_| "configuration")?;
        let graph = pathchord_policy::KubeConfig::from_documents(
            files.documents.iter().map(String::as_str),
        )
        .and_then(|g| g.into_policy_config())
        .map_err(|_| "configuration")?;
        if let Some(endpoint) = graph.ingress_service.and_then(|s| s.control_socket) {
            paths.insert(0, source.base_directory().join(endpoint));
        }
    }
    for path in paths {
        if let Some(s) = exchange(&path, "status.get", json!({})).await? {
            if !s["ingress"].is_object() {
                return Err("incompatible");
            }
            return Ok((Some(path), config));
        }
    }
    Ok((None, config))
}

fn daemon_command(
    network_admin: bool,
    links: Option<&str>,
    tun_mode: Option<&str>,
) -> Result<Command> {
    let mut command = sidecar("pathchord-ingressd")?;
    // A system manager may authenticate with polkit. Never launch a portable
    // binary with capabilities or elevate the webview. The user still owns
    // configuration, the control socket and the lifetime pipe.
    #[cfg(target_os = "linux")]
    if network_admin && !nix::unistd::Uid::effective().is_root() {
        use std::os::unix::fs::MetadataExt;
        let installed = Path::new("/usr/bin/pathchord-ingressd");
        if std::fs::canonicalize(command.get_program()).ok().as_deref() != Some(installed)
            || !installed
                .symlink_metadata()
                .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
            || !Path::new("/run/systemd/system").is_dir()
        {
            return Err("networkAdmin");
        }
        let mut unit = Command::new("/usr/bin/systemd-run");
        unit.args([
            "--system",
            "--pipe",
            "--wait",
            "--collect",
            "--quiet",
            "--expand-environment=no",
            "--property=NoNewPrivileges=yes",
            "--property=AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW",
            "--property=CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW",
        ])
        .arg(format!("--uid={}", nix::unistd::Uid::effective().as_raw()))
        .arg(format!("--gid={}", nix::unistd::Gid::effective().as_raw()))
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        if let Some(links) = links {
            unit.arg(format!("--setenv=PATHCHORD_DESKTOP_LINKS={links}"));
        }
        if let Some(mode) = tun_mode {
            unit.arg(format!("--setenv=PATHCHORD_DESKTOP_TUN={mode}"));
        }
        unit.arg("--").arg(installed);
        return Ok(unit);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = network_admin;
    command.env_remove("PATHCHORD_DESKTOP_TUN");
    if let Some(mode) = tun_mode {
        command.env("PATHCHORD_DESKTOP_TUN", mode);
    }
    command.env_remove("PATHCHORD_DESKTOP_LINKS");
    if let Some(links) = links {
        command.env("PATHCHORD_DESKTOP_LINKS", links);
    }
    Ok(command)
}

pub struct Owned {
    pub child: Child,
    pub capture: Option<String>,
    pub endpoint: PathBuf,
}

impl Host {
    pub async fn start(&mut self) -> Result<()> {
        self.start_with_capture(None).await
    }
    pub async fn start_with_capture(&mut self, capture: Option<String>) -> Result<()> {
        self.reap()?;
        if self.owned.is_some() || self.attached.is_some() || discover().await?.0.is_some() {
            return Err("existing");
        }
        let dir = self.directory()?;
        profiles::validate(&dir)?;
        let endpoint = self.socket();
        if exchange(&endpoint, "status.get", json!({}))
            .await?
            .is_some()
        {
            return Err("existing");
        }
        let (network_admin, tun, _) = profiles::capture_settings(&dir)?;
        let mut links = self.prefs.links.clone();
        if let Some(primary) = &capture {
            if !tun {
                return Err("captureLink");
            }
            if links.as_ref().is_some_and(|l| l.primary != *primary) {
                return Err("captureLink");
            }
            links.get_or_insert_with(|| crate::Links {
                mode: "system".into(),
                primary: primary.clone(),
                secondary: String::new(),
            });
        }
        let links = links
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .map_err(|_| "invalid")?;
        let mode = tun.then_some(if capture.is_some() {
            "capture"
        } else {
            "adapter"
        });
        let mut command = daemon_command(network_admin, links.as_deref(), mode)?;
        let child = command
            .arg("-C")
            .arg(&dir)
            .arg("--socket")
            .arg(&endpoint)
            .arg("--exit-on-stdin-close")
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|_| "binary")?;
        self.owned = Some(Owned {
            child,
            capture,
            endpoint: endpoint.clone(),
        });
        for _ in 0..if network_admin { 900 } else { 60 } {
            tokio::time::sleep(Duration::from_millis(100)).await;
            self.reap()?;
            if self.owned.is_none() {
                return Err("startup");
            }
            if let Some(s) = exchange(&endpoint, "status.get", json!({})).await? {
                if s["ingress"].is_object() {
                    return Ok(());
                }
                return Err("incompatible");
            }
        }
        if self.owned.is_some() {
            let _ = self.stop().await;
        }
        Err("timeout")
    }
    fn reap(&mut self) -> Result<()> {
        if let Some(proc) = self.owned.as_mut()
            && let Some(status) = proc.child.try_wait().map_err(|_| "control")?
        {
            self.owned = None;
            if !status.success() {
                return Err("startup");
            }
        }
        Ok(())
    }
    pub async fn stop(&mut self) -> Result<()> {
        let Some(owned) = self.owned.as_mut() else {
            return Err("independent");
        };
        drop(owned.child.stdin.take());
        for _ in 0..100 {
            self.reap()?;
            if self.owned.is_none() {
                return Ok(());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err("timeout")
    }
    pub fn socket(&self) -> PathBuf {
        #[cfg(windows)]
        {
            PathBuf::from(format!(r"\\.\pipe\pathchord-desktop-{}", self.prefs.device))
        }
        #[cfg(not(windows))]
        {
            self.root.join("desktop.sock")
        }
    }
    pub async fn attach(&mut self) -> Result<()> {
        if self.owned.is_some() {
            return Err("existing");
        }
        let path = self.offered.clone().ok_or("missing")?;
        if discover().await?.0.as_ref() != Some(&path) {
            return Err("conflict");
        }
        self.attached = Some(path);
        Ok(())
    }
    pub async fn state(&mut self) -> Result<Value> {
        self.reap()?;
        let mut view = json!({"preferences":self.prefs,"owner":"none"});
        let socket = if let Some(owned) = &self.owned {
            view["owner"] = json!("desktop");
            view["capture"] = json!(owned.capture);
            view["source"] = json!(self.directory()?);
            owned.endpoint.clone()
        } else if let Some(path) = &self.attached {
            view["owner"] = json!("external");
            path.clone()
        } else {
            let (found, config) = discover().await?;
            view["source"] = json!(config);
            view["endpoint"] = json!(found);
            self.offered = found;
            return Ok(view);
        };
        view["endpoint"] = json!(socket);
        let status = match read(&socket, "status.get").await {
            Ok(s) if s["ingress"].is_object() => s,
            _ => {
                view["unavailable"] = json!(true);
                return Ok(view);
            }
        };
        let health = IngressHealth::read(&status);
        for k in ["up", "down"] {
            if let Some(n) = status["payload"][k].as_u64() {
                view["payload"][k] = json!(n);
            }
        }
        if let Some(mode) = status["link_mode"].as_str() {
            view["linkMode"] = json!(mode);
        }
        view["uptime"] = status["ingress"]["uptime_seconds"].clone();
        view["ready"] = json!(health.ready);
        view["connected"] = json!(health.connected());
        view["sessions"] = json!(health.sessions);
        view["paths"] = json!(health.paths);
        view["generation"] = status["configuration_generation"].clone();
        view["reload"] = status["configuration_reload"]["state"].clone();
        view["freshness"] = status["runtime_snapshot"]["data_plane"].clone();
        if health.sessions.is_some() {
            view["streams"] = status["streams"].clone();
            view["targets"] = status["target_connections"].clone();
        }
        if let Ok(list) = read(&socket, "listeners.list").await {
            view["listeners"] = project(&list, &["id", "kind", "state", "bind", "freshness"]);
        }
        // Periodic observation must not start a Windows identity probe every
        // five seconds. Only the explicit review can show a verified effect.
        let proxy = &status["system_proxy"];
        view["enabled"] = proxy["enabled"].clone();
        view["restoration_state"] = proxy["restoration_state"].clone();
        view["owner_scope"] = json!(if cfg!(windows) {
            "unchecked"
        } else {
            "unsupported"
        });
        Ok(view)
    }

    pub async fn review_proxy(&self) -> Result<Value> {
        let socket = &self.owned.as_ref().ok_or("independent")?.endpoint;
        let proxy = read(socket, "system_proxy.get").await?;
        Ok(json!({
            "enabled":proxy["enabled"],
            "listener_id":proxy["listener_id"],
            "owner_scope":proxy["owner_scope"],
            "activation_available":proxy["activation_available"],
            "effect_verified":proxy["effect_verified"],
        }))
    }
    pub fn endpoint(&self) -> Result<&Path> {
        self.owned
            .as_ref()
            .map(|o| o.endpoint.as_path())
            .or(self.attached.as_deref())
            .ok_or("missing")
    }
    pub fn subscription_cache_command(
        &self,
        revision: &str,
        refresh: Option<&str>,
    ) -> Result<Command> {
        if self.owned.is_some() || self.attached.is_some() || self.guarded() {
            return Err("conflict");
        }
        let (text, current) = self.edit_source()?;
        if revision != current {
            return Err("conflict");
        }
        let directory = self.directory()?;
        profiles::inspect_at(&text, Some(&directory))?;
        let mut command = sidecar("pathchord-ingressd")?;
        command
            .arg("-C")
            .arg(directory)
            .arg("--desktop-subscription-cache")
            .arg(current)
            .stdout(Stdio::piped());
        if let Some(id) = refresh {
            command.arg("--desktop-refresh").arg(id);
        }
        Ok(command)
    }

    pub async fn inventory(&self, kind: &str) -> Result<Value> {
        let (operation, fields): (&str, &[&str]) = match kind {
            "nodes" => (
                "nodes.list",
                &[
                    "id",
                    "name",
                    "protocol",
                    "observed.state",
                    "observed.rtt_ms",
                    "eligible",
                    "preferred",
                    "generation",
                    "source.subscription",
                    "observed.diagnostic.code",
                ],
            ),
            "paths" => (
                "metrics.paths",
                &[
                    "session_id",
                    "path_id",
                    "egress_id",
                    "state",
                    "rtt_ms",
                    "freshness",
                    "bytes_sent",
                    "bytes_received",
                ],
            ),
            "sessions" => (
                "sessions.list",
                &[
                    "egress_id",
                    "session_id",
                    "state",
                    "ready_paths",
                    "eligible_transit_count",
                    "usable_path_count",
                    "freshness",
                    "bytes_sent",
                    "bytes_received",
                ],
            ),
            "subscriptions" => (
                "subscriptions.list",
                &[
                    "id",
                    "name",
                    "revision",
                    "state",
                    "enabled",
                    "last_refresh_at",
                    "cache_metadata.cache_diagnostic",
                ],
            ),
            "connections" => (
                "connections.list",
                &[
                    "connection_id",
                    "stream_id",
                    "opened_at",
                    "closed_at",
                    "close_reason",
                    "target_kind",
                    "state",
                    "protocol",
                    "session_id",
                    "listener_id",
                    "bytes_sent",
                    "bytes_received",
                    "freshness",
                ],
            ),
            _ => return Err("invalid"),
        };
        let mut list = read(self.endpoint()?, operation).await?;
        if matches!(kind, "nodes" | "subscriptions" | "sessions" | "paths") {
            for _ in 0..40 {
                let Some(token) = list["next_page_token"].as_str().filter(|t| !t.is_empty()) else {
                    break;
                };
                let mut next = exchange(self.endpoint()?, operation, json!({"page_token":token}))
                    .await?
                    .ok_or("missing")?;
                list["items"]
                    .as_array_mut()
                    .ok_or("control")?
                    .append(next["items"].as_array_mut().ok_or("control")?);
                list["next_page_token"] = next["next_page_token"].take();
            }
        }
        let mut result = project(&list, fields);
        if kind == "sessions" {
            for (session, raw) in result["items"]
                .as_array_mut()
                .ok_or("control")?
                .iter_mut()
                .zip(list["items"].as_array().ok_or("control")?)
            {
                for endpoint in raw["endpoint_states"].as_array().into_iter().flatten() {
                    if let Some(
                        code @ ("connect_error" | "connect_timeout" | "admission_error"
                        | "admission_timeout" | "admission_rejected"),
                    ) = endpoint["failure_reason"].as_str()
                    {
                        session[code] = json!(true);
                    }
                }
            }
        }
        Ok(result)
    }
    pub async fn payload(&self) -> Result<Value> {
        let value = read(self.endpoint()?, "payload.get").await?;
        let mut view = project(
            &value,
            &["id", "listener", "protocol", "route", "up", "down"],
        );
        view["more"] = json!(value["more"] == true);
        if let Some(hits) = value["hits"].as_object() {
            view["hits"] = Value::Object(
                hits.iter()
                    .filter(|(k, v)| {
                        v.is_u64() && (k.starts_with("EgressRule/") || k.starts_with("ProxyRule/"))
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            );
        }
        Ok(view)
    }
    pub async fn delegated_node_action(
        &self,
        client: &str,
        key: &str,
        change: Change<'_>,
        generation: u64,
    ) -> Result<()> {
        let socket = &self.owned.as_ref().ok_or("independent")?.endpoint;
        let req = change.delegated(Target::Owned, client, key, generation)?;
        send(socket, req).await?.ok_or("missing")?;
        Ok(())
    }

    pub async fn mutate(
        &self,
        action: &str,
        id: &str,
        revision: u64,
        generation: u64,
    ) -> Result<()> {
        let socket = &self.owned.as_ref().ok_or("independent")?.endpoint;
        let change = match action {
            "probe" => Change::Probe,
            "prefer" => Change::Prefer((!id.is_empty()).then_some(id)),
            "refresh" => Change::Refresh { id, revision },
            "enable"
                if cfg!(windows)
                    && read(socket, "system_proxy.get").await?["activation_available"] == true =>
            {
                Change::EnableProxy(id)
            }
            "disable" if cfg!(windows) => Change::DisableProxy,
            _ => return Err("denied"),
        };
        let request_id = crate::random_id().map_err(|_| "control")?;
        let req = change.request(
            Target::Owned,
            "desktop",
            format!("{request_id:032x}"),
            generation,
        )?;
        send(socket, req).await?.ok_or("missing")?;
        Ok(())
    }
}

fn project(list: &Value, fields: &[&str]) -> Value {
    let rows = list["items"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| {
            let mut row = json!({});
            for key in fields {
                let v = key.split('.').fold(item, |v, k| &v[k]);
                if v.is_string() || v.is_number() || v.is_boolean() {
                    row[*key] = v.clone();
                }
            }
            row
        })
        .collect::<Vec<_>>();
    json!({"items":rows,"more":list["next_page_token"].as_str().is_some_and(|s|!s.is_empty())})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn no_credentials_or_destinations_in_device_rows() {
        let rows = json!({"items":[{"id":"n","observed":{"state":"ready","url":"private"},"target":"private","password":"private"}]});
        assert_eq!(
            project(&rows, &["id", "observed.state"]),
            json!({"items":[{"id":"n","observed.state":"ready"}],"more":false})
        );
    }
}
