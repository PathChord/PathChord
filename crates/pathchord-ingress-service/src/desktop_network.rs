//! Desktop sidecar interface selection. DNS continues to use the OS resolver.
use pathchord_transit::outbound::{self, NetworkGuard, NetworkHost};
use serde_json::json;
use std::{
    io,
    net::{IpAddr, ToSocketAddrs},
    sync::{Arc, RwLock},
    time::Duration,
};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    primary: String,
    secondary: String,
    mode: String,
}
type Addresses = [Vec<IpAddr>; 2];
struct Host(RwLock<Addresses>);
impl NetworkHost for Host {
    fn source(&self, id: u64, ipv4: bool) -> io::Result<Option<IpAddr>> {
        let index = match id {
            1 => 0,
            2 => 1,
            _ => return Err(io::Error::other("unknown link")),
        };
        self.0.read().unwrap_or_else(|e| e.into_inner())[index]
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == ipv4)
            .map(Some)
            .ok_or_else(|| io::Error::other("network family unavailable"))
    }
    fn bind(&self, _: i32, _: u64) -> bool {
        true
    }
    fn resolve(&self, host: &str, _: u64) -> io::Result<Vec<IpAddr>> {
        Ok((host, 0).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
    // Neither desktop link is billed by this host.
    fn persist(&self, _: u64, _: u64, _: bool) -> bool {
        false
    }
}
impl Selection {
    fn addresses(&self) -> io::Result<Addresses> {
        let mut result: Addresses = Default::default();
        for nic in getifaddrs::getifaddrs()? {
            if !nic.flags.contains(getifaddrs::InterfaceFlags::UP) {
                continue;
            }
            let Some(ip) = nic
                .address
                .ip_addr()
                .filter(|ip| !ip.is_loopback() && !ip.is_unspecified())
            else {
                continue;
            };
            if nic.name == self.primary {
                result[0].push(ip);
            } else if nic.name == self.secondary {
                result[1].push(ip);
            }
        }
        for addresses in &mut result {
            addresses.sort();
            addresses.dedup();
        }
        Ok(result)
    }
    fn plan(&self, addresses: &Addresses, generation: u64) -> String {
        let mut networks = vec![];
        for (i, ips) in addresses.iter().enumerate() {
            if !ips.is_empty() {
                networks.push(json!({"id":i+1,"kind":if i==0{"other"}else{"cellular"},"metered":false,"roaming":false}));
            }
        }
        json!({"mode":self.mode,"generation":generation,"primary":1,"cellular":2,"networks":networks,"consent":true,"allowRoaming":false,"suppressCopies":false,"limit":null,"used":0,"epoch":1}).to_string()
    }
}
pub(super) struct Links {
    selection: Selection,
    host: Arc<Host>,
    _guard: NetworkGuard,
}
impl Links {
    pub fn start() -> io::Result<Option<Self>> {
        let Ok(raw) = std::env::var("PATHCHORD_DESKTOP_LINKS") else {
            return Ok(None);
        };
        let selection: Selection = serde_json::from_str(&raw)?;
        if selection.primary.is_empty()
            || selection.primary == selection.secondary
            || !matches!(selection.mode.as_str(), "cold" | "hot" | "aggregate")
            || selection.secondary.is_empty()
        {
            return Err(io::Error::other("invalid pair"));
        }
        let addresses = selection.addresses()?;
        if addresses.iter().all(Vec::is_empty) {
            return Err(io::Error::other("links unavailable"));
        }
        let plan = selection.plan(&addresses, 1);
        let host = Arc::new(Host(RwLock::new(addresses)));
        let guard = outbound::install_network(host.clone(), &plan)?;
        Ok(Some(Self {
            selection,
            host,
            _guard: guard,
        }))
    }
    pub async fn watch(&self) {
        let mut generation = 1;
        loop {
            tokio::time::sleep(Duration::from_secs(3)).await;
            let next = self.selection.addresses().unwrap_or_default();
            let mut current = self.host.0.write().unwrap_or_else(|e| e.into_inner());
            if *current == next {
                continue;
            }
            *current = next;
            generation += 1;
            let plan = self.selection.plan(&current, generation);
            drop(current);
            if !outbound::network_changed(&plan) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn physical_addresses_and_plans_follow_link_loss() {
        let mut selection = Selection {
            primary: "a".into(),
            secondary: "b".into(),
            mode: "aggregate".into(),
        };
        let addresses = [
            vec!["192.0.2.1".parse().unwrap()],
            vec!["192.0.2.2".parse().unwrap()],
        ];
        let host = Host(RwLock::new(addresses.clone()));
        assert_eq!(host.source(2, true).unwrap(), Some(addresses[1][0]));
        assert!(host.source(2, false).is_err());
        let plan: serde_json::Value = serde_json::from_str(&selection.plan(&addresses, 1)).unwrap();
        assert_eq!(plan["networks"].as_array().unwrap().len(), 2);
        selection.mode = "cold".into();
        let down: serde_json::Value =
            serde_json::from_str(&selection.plan(&[vec![], addresses[1].clone()], 2)).unwrap();
        assert_eq!(down["networks"][0]["id"], 2);
    }
}
