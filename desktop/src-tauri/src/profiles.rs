//! Private local settings with a redacted editor projection.
pub(crate) mod editor;
use crate::{Host, Result, service::sidecar};
pub use editor::validate_geo;
use pathchord_config::{MAX_CONFIGURATION_BYTES, ResourceChange, SourceTransaction};
use pathchord_policy::{
    CompiledPolicy, Generation, KubeConfig, pairing::Document, resource_objects,
};
use serde_json::{Value, json};
use std::{fs, io::Read, path::Path};

pub const DEFAULT: &str = include_str!("../../../examples/ingress-direct.yaml");
const MANAGED: &str = "managed.yaml";

pub fn private_dir(dir: &Path) -> Result<()> {
    let mut create = fs::DirBuilder::new();
    create.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        create.mode(0o700);
    }
    create.create(dir).map_err(|_| "storage")?;
    let meta = dir.symlink_metadata().map_err(|_| "storage")?;
    if !meta.is_dir() {
        return Err("storage");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != nix::unistd::Uid::effective().as_raw() || meta.mode() & 0o077 != 0 {
            return Err("private");
        }
    }
    Ok(())
}

pub fn read(path: &Path) -> Result<String> {
    if !path
        .symlink_metadata()
        .is_ok_and(|m| m.is_file() && m.len() <= MAX_CONFIGURATION_BYTES)
    {
        return Err("file");
    }
    let mut s = String::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_CONFIGURATION_BYTES + 1).read_to_string(&mut s))
        .map_err(|_| "file")?;
    if s.len() > MAX_CONFIGURATION_BYTES as usize {
        return Err("file");
    }
    Ok(s)
}

pub(crate) fn objects(s: &str) -> Result<Vec<Value>> {
    resource_objects(s)
        .map_err(|_| "invalid")?
        .into_iter()
        .map(|v| serde_json::to_value(v).map_err(|_| "invalid"))
        .collect()
}
// Keep normalized snapshots in the daemon's private state/subscriptions root.
// Hash the complete canonical id so namespaces and filesystem separators are safe.
fn default_caches(rows: &mut [Value]) -> Result<()> {
    for row in rows
        .iter_mut()
        .filter(|r| r["kind"] == "Subscription" && r["spec"]["cache"].is_null())
    {
        let id = pathchord_policy::ResourceIdentity {
            namespace: row["metadata"]["namespace"].as_str().unwrap_or("default"),
            name: row["metadata"]["name"].as_str().ok_or("invalid")?,
        }
        .into_id();
        let spec = row["spec"].as_object_mut().ok_or("invalid")?;
        spec.insert(
            "cache".into(),
            json!({"path":format!("{}.snapshot",revision(&id)), "maxAgeSeconds":86400}),
        );
    }
    Ok(())
}

fn is_rule(v: &Value) -> bool {
    matches!(
        v["kind"].as_str(),
        Some("FallbackPolicy" | "ProxyRule" | "EgressRule")
    )
}
pub(crate) fn documents(rows: &[Value]) -> Result<String> {
    rows.iter()
        .map(|v| serde_yaml::to_string(v).map_err(|_| "invalid"))
        .collect::<Result<Vec<_>>>()
        .map(|v| v.join("\n---\n"))
}
pub(crate) fn revision(s: &str) -> String {
    revision_bytes(s.as_bytes())
}

pub(crate) fn revision_bytes(bytes: &[u8]) -> String {
    orion::hazardous::hash::sha2::sha256::Sha256::digest(bytes)
        .expect("bounded profile")
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
fn inspect(s: &str) -> Result<Value> {
    inspect_at(s, None)
}
pub(crate) fn inspect_at(s: &str, dir: Option<&Path>) -> Result<Value> {
    if s.len() > MAX_CONFIGURATION_BYTES as usize {
        return Err("invalid");
    }
    let graph = KubeConfig::from_yaml(s)
        .and_then(|g| g.into_validated_snapshot(Generation::new(1)))
        .map_err(|_| "invalid")?;
    let cfg = graph.config();
    for path in cfg
        .geo_site_databases
        .iter()
        .map(|g| &g.path)
        .chain(cfg.geo_ip_databases.iter().map(|g| &g.path))
    {
        let name = path
            .strip_prefix("../geo-")
            .and_then(|s| s.strip_suffix(".dat"))
            .ok_or("external")?;
        if name.len() != 32
            || !name.bytes().all(|b| b.is_ascii_hexdigit())
            || !dir.is_some_and(|d| d.join(path).symlink_metadata().is_ok_and(|m| m.is_file()))
        {
            return Err("external");
        }
    }
    if cfg.listeners.is_empty()
        || cfg.listeners.iter().any(|l| {
            use pathchord_policy::ListenerKind;
            let loopback = l.bind.as_ref().is_some_and(|a| {
                a.host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
            });
            let allowed = match l.kind {
                ListenerKind::Tun => {
                    dir.is_some()
                        && cfg!(any(windows, target_os = "linux"))
                        && l.interface.as_deref() == Some("PathChord")
                        && l.address.as_deref() == Some("198.18.0.1/30")
                        && l.mtu.unwrap_or(1500) == 1500
                        && cfg
                            .listeners
                            .iter()
                            .filter(|l| l.kind == ListenerKind::Tun)
                            .count()
                            == 1
                }
                ListenerKind::Tproxy | ListenerKind::Redirect => {
                    dir.is_some() && cfg!(target_os = "linux") && loopback
                }
                _ => loopback,
            };
            !allowed || l.credentials_ref.is_some()
        })
        || cfg.subscriptions.iter().any(|p| {
            p.source.credentials_ref.is_some()
                || p.cache.as_ref().is_some_and(|c| {
                    Path::new(&c.path).components().count() != 1
                        || Path::new(&c.path).file_name().is_none()
                })
        })
        || cfg
            .transit_proxies
            .iter()
            .any(|n| n.credentials_ref.is_some())
    {
        return Err("external");
    }
    CompiledPolicy::compile_with_source(&graph, dir).map_err(|_| "invalid")?;
    let peers = cfg.egresses.iter().map(|e| {
        let endpoints = e.endpoints.iter().map(|endpoint| {
            let host = &endpoint.host;
            let port = endpoint.port;
            if host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            }
        }).collect::<Vec<_>>();
        json!({"name":e.id.as_str(),"pin":e.public_key,"next":e.next_public_key,"endpoints":endpoints})
    }).collect::<Vec<_>>();
    Ok(json!({
        "listeners": cfg.listeners.len(),
        "subscriptions": cfg.subscriptions.len(),
        "nodes": cfg.transit_proxies.len(),
        "peers": peers,
        "revision": revision(s)
    }))
}

pub fn capture_settings(dir: &Path) -> Result<(bool, bool, String)> {
    let text = read(&dir.join(MANAGED))?;
    let rows = objects(&text)?;
    let tun = rows
        .iter()
        .any(|r| r["kind"] == "Listener" && r["spec"]["type"] == "tun");
    let admin = rows.iter().any(|row| {
        row["kind"] == "Listener"
            && matches!(
                row["spec"]["type"].as_str(),
                Some("tun" | "tproxy" | "redirect")
            )
    });
    Ok((admin, tun, revision(&text)))
}

pub fn validate(dir: &Path) -> Result<()> {
    let source = read(&dir.join(MANAGED))?;
    inspect_at(&source, Some(dir))?;
    let status = sidecar("pathchordctl")?
        .arg("--config-dir")
        .arg(dir)
        .args(["config", "validate"])
        .status()
        .map_err(|_| "binary")?;
    if status.success() {
        Ok(())
    } else {
        Err("invalid")
    }
}

pub struct Pending {
    pub pairing: Option<crate::invitation::Pairing>,
    pub summary: Value,
    pub base: Option<String>,
    pub running: bool,
    pub source: String,
    pub token: String,
}

impl Host {
    pub fn directory(&self) -> Result<std::path::PathBuf> {
        Ok(self.root.join("config"))
    }

    pub async fn initialize(&mut self) -> Result<()> {
        let dir = self.directory()?;
        private_dir(&dir)?;
        if dir.join(MANAGED).try_exists().map_err(|_| "storage")? {
            let rows = objects(&read(&dir.join(MANAGED))?)?;
            let service = rows
                .iter()
                .find(|row| row["kind"] == "IngressService")
                .ok_or("external")?;
            if service["spec"] != self.managed_service()["spec"] {
                return Err("external");
            }
            if !self
                .root
                .join("identity.key")
                .symlink_metadata()
                .is_ok_and(|m| m.is_file())
            {
                return Err("identity");
            }
        } else {
            let view = self.preview("Ingress".into(), DEFAULT.into())?;
            self.save(view["token"].as_str().ok_or("invalid")?.into())
                .await?;
        }
        Ok(())
    }

    fn managed_service(&self) -> Value {
        json!({"apiVersion":"pathchord.io/v1","kind":"IngressService","metadata":{"name":"desktop"},"spec":{
            "ingressId":self.prefs.device,"dataDir":"../state","credentialsDir":"../credentials","identity":"../identity.key"
        }})
    }

    pub fn public_request(&self) -> Result<String> {
        let key = self.root.join("identity.key");
        let file = self.root.join(format!(
            "request-{:032x}.json",
            crate::random_id().map_err(|_| "storage")?
        ));
        if !key.try_exists().map_err(|_| "storage")?
            && (self
                .directory()?
                .join(MANAGED)
                .try_exists()
                .map_err(|_| "storage")?
                || !sidecar("pathchordctl")?
                    .args(["keygen", "--identity-file"])
                    .arg(&key)
                    .status()
                    .map_err(|_| "binary")?
                    .success())
        {
            return Err("identity");
        }
        if !sidecar("pathchordctl")?
            .args(["identity", "request", "--identity-file"])
            .arg(&key)
            .arg("--ingress-id")
            .arg(&self.prefs.device)
            .arg("--file")
            .arg(&file)
            .status()
            .map_err(|_| "binary")?
            .success()
        {
            return Err("identity");
        }
        let data = read(&file);
        let _ = fs::remove_file(file);
        data
    }

    pub fn identity(&self) -> Result<Value> {
        let data = self.public_request()?;
        let qr = qrcodegen::QrCode::encode_binary(data.as_bytes(), qrcodegen::QrCodeEcc::Medium)
            .map_err(|_| "invalid")?;
        let rows = (0..qr.size())
            .map(|y| {
                (0..qr.size())
                    .map(|x| qr.get_module(x, y))
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        Ok(json!({"request":data,"matrix":rows}))
    }

    pub fn preview(&mut self, name: String, text: String) -> Result<Value> {
        self.pending = None;
        if self.attached.is_some()
            || name.is_empty()
            || name.len() > 256
            || name.chars().any(char::is_control)
        {
            return Err("invalid");
        }
        let dir = self.directory()?;
        let path = dir.join(MANAGED);
        let before = if path.try_exists().map_err(|_| "storage")? {
            Some(read(&path)?)
        } else {
            None
        };
        let card = text.trim_start().starts_with('{')
            && serde_json::from_str::<Value>(&text).is_ok_and(|v| v["kind"] == "connection");
        let source = if card {
            let doc = Document::decode(text.as_bytes()).map_err(|_| "invalid")?;
            let current = before.as_deref().ok_or("conflict")?;
            let extra = pathchord_policy::pairing::connection_resources(&doc, &objects(current)?)?;
            if extra.is_empty() {
                current.to_owned()
            } else {
                format!("{current}\n---\n{}", documents(&extra)?)
            }
        } else {
            let mut items = objects(&text)?;
            if items.iter().any(|v| v["kind"] == "IngressService") {
                return Err("external");
            }
            default_caches(&mut items)?;
            items.push(self.managed_service());
            documents(&items)?
        };
        let mut summary = inspect_at(&source, card.then_some(dir.as_path()))?;
        self.check_pins(&summary)?;
        summary["card"] = json!(card);
        summary["running"] = json!(self.owned.is_some());
        let token = format!("{:032x}", crate::random_id().map_err(|_| "storage")?);
        summary["token"] = json!(token);
        summary["name"] = json!(name);
        self.pending = Some(Pending {
            pairing: None,
            summary: summary.clone(),
            base: before.as_deref().map(revision),
            running: self.owned.is_some(),
            source,
            token,
        });
        Ok(summary)
    }

    pub fn check_pins(&self, summary: &Value) -> Result<()> {
        let dir = self.directory()?;
        if dir.join(MANAGED).try_exists().map_err(|_| "storage")? {
            let saved = inspect_at(&read(&dir.join(MANAGED))?, Some(&dir))?;
            for peer in summary["peers"].as_array().ok_or("invalid")? {
                if saved["peers"].as_array().is_some_and(|rows| {
                    rows.iter()
                        .any(|row| row["name"] == peer["name"] && row["pin"] != peer["pin"])
                }) {
                    return Err("pin");
                }
            }
        }
        Ok(())
    }

    pub async fn save(&mut self, token: String) -> Result<()> {
        if self.attached.is_some() {
            return Err("stopFirst");
        }
        let review = self
            .pending
            .as_ref()
            .filter(|p| p.token == token)
            .ok_or("conflict")?;
        if review.running != self.owned.is_some() {
            return Err("conflict");
        }
        self.check_pins(&review.summary)?;
        let identity = self.request_document()?;
        if let Some(pairing) = &review.pairing {
            pairing.can_save(&identity)?;
        }
        let pending = self.pending.take().ok_or("conflict")?;
        if let Some(expected) = pending.base {
            let (before, actual) = self.edit_source()?;
            if actual != expected {
                return Err("conflict");
            }
            if pending.source == before {
                return Ok(());
            }
            return self
                .apply_source(before, pending.source, pending.running)
                .await;
        }
        let dir = self.directory()?;
        private_dir(&dir)?;

        private_dir(&self.root.join("state"))?;
        private_dir(&self.root.join("credentials"))?;
        SourceTransaction::begin(dir.clone())
            .await
            .map_err(|_| "storage")?
            .commit(&[ResourceChange {
                path: MANAGED.into(),
                before: None,
                after: pending.source,
            }])
            .map_err(|_| "storage")?;
        validate(&dir)
    }

    pub fn rules(&self) -> Result<Value> {
        if self.attached.is_some() {
            return Err("independent");
        }
        let s = read(&self.directory()?.join(MANAGED))?;
        let rules = objects(&s)?
            .into_iter()
            .filter(is_rule)
            .map(|mut row| {
                if let Some(metadata) = row["metadata"].as_object_mut() {
                    metadata.retain(|key, _| matches!(key.as_str(), "name" | "namespace"));
                }
                row
            })
            .collect::<Vec<_>>();
        let mut view = inspect_at(&s, Some(&self.directory()?))?;
        view["yaml"] = json!(documents(&rules)?);
        Ok(view)
    }
    pub async fn save_rules(&self, expected: String, draft: String) -> Result<()> {
        if self.attached.is_some() {
            return Err("independent");
        }
        let dir = self.directory()?;
        let before = read(&dir.join(MANAGED))?;
        if revision(&before) != expected {
            return Err("conflict");
        }
        if draft.len() > 1024 * 1024 {
            return Err("invalid");
        }
        let mut rules = objects(&draft)?;
        if rules.iter().any(|r| {
            r["metadata"].as_object().is_some_and(|m| {
                m.keys()
                    .any(|k| !matches!(k.as_str(), "namespace" | "name"))
            })
        }) {
            return Err("invalid");
        }
        if !rules.iter().all(is_rule) {
            return Err("invalid");
        }
        let mut rows = objects(&before)?;
        for rule in &mut rules {
            if let Some(original) = rows.iter().find(|old| {
                old["kind"] == rule["kind"]
                    && old["metadata"]["name"] == rule["metadata"]["name"]
                    && old["metadata"]["namespace"] == rule["metadata"]["namespace"]
            }) {
                rule["metadata"] = original["metadata"].clone();
            }
        }
        rows.retain(|v| !is_rule(v));
        rows.extend(rules);
        let mut after = documents(&rows)?;
        after.push('\n');
        for line in before
            .lines()
            .filter(|line| line.starts_with(editor::DISABLED))
        {
            after.push_str(line);
            after.push('\n');
        }
        inspect_at(&after, Some(&dir))?;
        SourceTransaction::begin(dir)
            .await
            .map_err(|_| "storage")?
            .commit(&[ResourceChange {
                path: MANAGED.into(),
                before: Some(before),
                after,
            }])
            .map_err(|_| "conflict")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_separates_ipv6_addresses_from_ports() {
        let profile = include_str!("../../../examples/ingress-egress.yaml").replace(
            "REPLACE_WITH_EGRESS_PUBLIC_KEY",
            "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE",
        );
        assert_eq!(
            inspect(&profile).unwrap()["peers"][0]["endpoints"],
            json!(["127.0.0.1:9443", "[::1]:8443", "egress.example.net:443"])
        );
    }

    #[tokio::test]
    #[ignore = "requires packaged pathchordctl in PATHCHORD_TEST_BIN_DIR"]
    async fn enrollment_preserves_local_graph_and_rejects_stale_reviews() {
        let root =
            std::env::temp_dir().join(format!("pc-single-{:032x}", crate::random_id().unwrap()));
        let mut host = Host::open(root.clone()).unwrap();
        host.initialize().await.unwrap();
        let initial = host.edit_source().unwrap();
        let other_root = root.with_extension("other");
        let mut other = Host::open(other_root.clone()).unwrap();
        other.initialize().await.unwrap();
        assert_ne!(host.prefs.device, other.prefs.device);
        assert_ne!(
            fs::read(root.join("identity.key")).unwrap(),
            fs::read(other_root.join("identity.key")).unwrap()
        );
        let other_source = other.edit_source().unwrap();
        drop(other);
        host.initialize().await.unwrap();
        assert_eq!(host.edit_source().unwrap(), initial);
        let source = include_str!("../../../examples/ingress-subscriptions.yaml");
        let imported = host.preview("office".into(), source.into()).unwrap();
        host.save(imported["token"].as_str().unwrap().into())
            .await
            .unwrap();
        let before = host.edit_source().unwrap();
        let card = r#"{"v":1,"kind":"connection","egressId":"exit","publicKey":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE","endpoints":[{"host":"exit.example","port":443}]}"#;
        let review = host.pairing_preview(card).unwrap();
        assert!(!review.to_string().contains("provider.example"));
        let path = host.directory().unwrap().join(MANAGED);
        let edited = format!("{}\n# local edit\n", before.0);
        fs::write(&path, &edited).unwrap();
        assert_eq!(
            host.save(review["token"].as_str().unwrap().into()).await,
            Err("conflict")
        );
        assert_eq!(read(&path).unwrap(), edited);
        for id in ["exit", "remote", "remote"] {
            let review = host.pairing_preview(&card.replace("exit", id)).unwrap();
            host.save(review["token"].as_str().unwrap().into())
                .await
                .unwrap();
        }
        let after = read(&path).unwrap();
        assert!(after.starts_with(&edited));
        assert_eq!(after.matches("kind: Egress\n").count(), 2);
        assert!(!after.contains("kind: EgressRule"));
        assert_eq!(
            host.pairing_preview(&card.replace("AQEB", "BQEB")),
            Err("pin")
        );
        let identity = root.join("identity.key");
        fs::rename(&identity, root.join("original.key")).unwrap();
        assert_eq!(host.public_request(), Err("identity"));
        assert!(!identity.exists());
        drop(host);
        let reopened = Host::open(other_root.clone()).unwrap();
        assert_eq!(reopened.edit_source().unwrap(), other_source);
        drop(reopened);
        fs::remove_dir_all(other_root).unwrap();
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    #[ignore = "requires role binaries and isolated runtime"]
    async fn desktop_subscription_writes_a_private_snapshot_and_reports_nodes() {
        use std::{io::Write, net::TcpListener};
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let port = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let root =
            std::env::temp_dir().join(format!("pc-cache-{:032x}", crate::random_id().unwrap()));
        let mut host = Host::open(root.clone()).unwrap();
        let input = format!(
            "{}\n---\napiVersion: pathchord.io/v1\nkind: Subscription\nmetadata: {{name: provider}}\nspec:\n  source: {{type: clash, url: 'http://{address}/nodes'}}\n  refresh: {{maxAttempts: 1}}",
            DEFAULT.replace(":7890", &format!(":{port}"))
        );
        let preview = host.preview("local".into(), input).unwrap();
        host.save(preview["token"].as_str().unwrap().into())
            .await
            .unwrap();
        let view = host.open_profile().unwrap();
        let cache = view["cacheFiles"]
            .as_object()
            .unwrap()
            .keys()
            .next()
            .unwrap();
        assert!(view["cacheFiles"][cache].is_null());
        let mut draft = view["rows"].clone();
        let provider = draft
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|r| r["kind"] == "Subscription")
            .unwrap();
        provider["desktopDisplayName"] = json!("测试机场");
        let revision = view["revision"].as_str().unwrap();
        let checked = host.check_profile(revision, draft).unwrap();
        host.apply_profile(revision, checked["yaml"].as_str().unwrap().into(), false)
            .await
            .unwrap();
        drop(host);
        let mut host = Host::open(root.clone()).unwrap();
        host.initialize().await.unwrap();
        let reopened = host.open_profile().unwrap();
        let provider = reopened["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == "Subscription")
            .unwrap();
        assert_eq!(provider["desktopDisplayName"], "测试机场");
        assert_eq!(provider["metadata"]["name"], "provider");
        assert_eq!(provider["spec"]["source"]["url"], "<keep-private>");
        assert_eq!(provider["spec"]["cache"]["path"], *cache);
        let path = host.directory().unwrap().join(MANAGED);
        let edited = path.clone();
        let fixture = std::thread::spawn(move || {
            for attempt in 0..2 {
                let (mut stream, _) = server.accept().unwrap();
                use std::io::{BufRead, BufReader};
                let mut request = BufReader::new(&stream);
                let mut line = String::new();
                while request.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                    line.clear();
                }
                if attempt == 1 {
                    // Simulate an external edit while the fetch is waiting for a response.
                    fs::OpenOptions::new()
                        .append(true)
                        .open(&edited)
                        .unwrap()
                        .write_all(b"\n# changed during fetch\n")
                        .unwrap();
                }
                let name = if attempt == 0 { "test" } else { "stale" };
                let body = format!(
                    "proxies: [{{name: {name}, type: socks5, server: 127.0.0.1, port: 1080}}]\n"
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let current = reopened["revision"].as_str().unwrap();
        let offline = |host: &Host, id: Option<&str>| {
            crate::service::read_subscription_cache(
                &mut host.subscription_cache_command(current, id)?,
            )
        };
        assert!(host.subscription_cache_command("stale", None).is_err());
        assert_eq!(offline(&host, None).unwrap()["items"], json!([]));
        offline(&host, Some("provider")).unwrap();
        assert!(host.owned.is_none());
        drop(host);
        let mut host = Host::open(root.clone()).unwrap();
        host.initialize().await.unwrap();
        let stored = offline(&host, None).unwrap();
        assert_eq!(stored["items"][0]["source.subscription"], "provider");
        assert_eq!(stored["items"][0]["name"], "test");
        assert_eq!(stored["items"][0]["protocol"], "socks5");
        assert_eq!(stored["items"][0]["observed.state"], "unknown");
        assert!(!stored.to_string().contains("127.0.0.1"));
        let original = read(&path).unwrap();
        assert!(offline(&host, Some("provider")).is_err());
        fixture.join().unwrap();
        assert_ne!(read(&path).unwrap(), original);
        fs::write(&path, original).unwrap();
        // The provider is now offline. Neither failure can replace the committed cache.
        assert!(offline(&host, Some("provider")).is_err());
        assert_eq!(offline(&host, None).unwrap(), stored);
        host.start().await.unwrap();
        assert!(host.subscription_cache_command(current, None).is_err());
        let snapshot = root.join("state/subscriptions").join(cache);
        for _ in 0..100 {
            if snapshot.exists()
                && host.inventory("nodes").await.unwrap()["items"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|r| r["source.subscription"] == "provider")
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let nodes = host.inventory("nodes").await.unwrap();
        let status = host.inventory("subscriptions").await.unwrap();
        host.stop().await.unwrap();
        assert!(snapshot.is_file(), "{status}");
        assert!(host.open_profile().unwrap()["cacheFiles"][cache].is_number());
        assert_eq!(nodes["items"][0]["source.subscription"], "provider");
        assert_eq!(nodes["items"][0]["protocol"], "socks5");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(snapshot.metadata().unwrap().permissions().mode() & 0o077, 0);
        }
        drop(host);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn caches_are_private_per_namespace_and_preserve_explicit_paths() {
        let mut rows = vec![json!({"kind":"Subscription","metadata":{"name":"one"},"spec":{}}); 3];
        rows[1]["metadata"]["namespace"] = json!("office");
        rows[2]["spec"]["cache"] = json!({"path":"custom.json","maxAgeSeconds":600});
        default_caches(&mut rows).unwrap();
        assert_ne!(rows[0]["spec"]["cache"], rows[1]["spec"]["cache"]);
        assert_eq!(rows[0]["spec"]["cache"]["maxAgeSeconds"], 86400);
        assert_eq!(rows[2]["spec"]["cache"]["path"], "custom.json");
        let saved = rows.clone();
        default_caches(&mut rows).unwrap();
        assert_eq!(rows, saved);
    }

    #[test]
    fn private_profile_validation() {
        assert!(inspect(DEFAULT).is_ok());
        assert!(inspect(&DEFAULT.replace("127.0.0.1", "0.0.0.0")).is_err());
        assert!(inspect(&DEFAULT.replace("action: direct", "action: invalid")).is_err());
        assert_ne!(
            revision(DEFAULT),
            revision(&DEFAULT.replace("direct", "reject"))
        );
    }
}
