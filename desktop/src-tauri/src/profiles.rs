//! Private, single-source profiles with a redacted editor projection.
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
    orion::hazardous::hash::sha2::sha256::Sha256::digest(s.as_bytes())
        .expect("bounded profile")
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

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
    pub name: String,
    pub source: String,
    pub token: String,
}

impl Host {
    pub fn directory(&self) -> Result<std::path::PathBuf> {
        if self.prefs.selected.is_empty() {
            return Err("profile");
        }
        self.profile_dir(&self.prefs.selected)
    }
    fn profile_dir(&self, id: &str) -> Result<std::path::PathBuf> {
        if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("profile");
        }
        Ok(self.root.join(id).join("config"))
    }
    pub fn profiles(&self) -> Result<Vec<Value>> {
        Ok(self
            .prefs
            .profiles
            .iter()
            .map(|(id, name)| json!({"id":id,"name":name}))
            .collect())
    }
    pub fn public_request(&self) -> Result<String> {
        let key = self.root.join("identity.key");
        let mut ctl = sidecar("pathchordctl")?;
        let file = self.root.join(format!(
            "request-{:032x}.json",
            crate::random_id().map_err(|_| "storage")?
        ));
        if !key.try_exists().map_err(|_| "storage")?
            && !ctl
                .args(["keygen", "--identity-file"])
                .arg(&key)
                .status()
                .map_err(|_| "binary")?
                .success()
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
        let mut items = if text.trim_start().starts_with('{')
            && serde_json::from_str::<Value>(&text)
                .is_ok_and(|v| v.get("kind") == Some(&json!("connection")))
        {
            let doc = Document::decode(text.as_bytes()).map_err(|_| "invalid")?;
            let Document::Connection {
                egress_id,
                public_key,
                endpoints,
                ..
            } = doc
            else {
                return Err("invalid");
            };
            let mut values = objects(include_str!("../../../examples/ingress-egress.yaml"))?;
            for v in &mut values {
                if v["kind"] == "Egress" {
                    v["metadata"]["name"] = json!(egress_id);
                    v["spec"]["publicKey"] = json!(public_key);
                    v["spec"]["endpoints"] = json!(endpoints);
                } else if v["kind"] == "EgressRule" {
                    v["spec"]["egressRef"] = json!(egress_id)
                }
            }
            values
        } else {
            objects(&text)?
        };
        if items.iter().any(|v| v["kind"] == "IngressService") {
            return Err("external");
        }
        items.push(json!({"apiVersion":"pathchord.io/v1","kind":"IngressService","metadata":{"name":"desktop"},"spec":{
            "ingressId":self.prefs.device,"dataDir":"../state","credentialsDir":"../credentials","identity":"../../identity.key"
        }}));
        let source = documents(&items)?;
        let mut summary = inspect(&source)?;
        self.check_pins(&summary)?;
        let token = format!("{:032x}", crate::random_id().map_err(|_| "storage")?);
        summary["token"] = json!(token);
        summary["name"] = json!(name);
        self.pending = Some(Pending {
            pairing: None,
            summary: summary.clone(),
            name,
            source,
            token,
        });
        Ok(summary)
    }

    pub fn check_pins(&self, summary: &Value) -> Result<()> {
        for id in self.prefs.profiles.keys() {
            let dir = self.profile_dir(id)?;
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
        if self.owned.is_some() || self.attached.is_some() {
            return Err("stopFirst");
        }
        let review = self
            .pending
            .as_ref()
            .filter(|p| p.token == token)
            .ok_or("conflict")?;
        self.check_pins(&review.summary)?;
        let identity = self.request_document()?;
        if let Some(pairing) = &review.pairing {
            pairing.can_save(&identity)?;
        }
        let pending = self.pending.take().ok_or("conflict")?;
        let dir = self.profile_dir(&token)?;
        private_dir(&dir)?;
        let profile = dir.parent().ok_or("storage")?;
        private_dir(&profile.join("state"))?;
        private_dir(&profile.join("credentials"))?;
        SourceTransaction::begin(dir.clone())
            .await
            .map_err(|_| "storage")?
            .commit(&[ResourceChange {
                path: MANAGED.into(),
                before: None,
                after: pending.source,
            }])
            .map_err(|_| "storage")?;
        validate(&dir)?;
        let mut prefs = self.prefs.clone();
        prefs.profiles.insert(token.clone(), pending.name);
        prefs.selected = token;
        self.store(prefs)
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
