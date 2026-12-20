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
struct Host(RwLock<Addresses>, #[cfg(target_os = "linux")] [String; 2]);
impl NetworkHost for Host {
    #[cfg(target_os = "linux")]
    fn device(&self, id: u64) -> Option<&str> {
        self.1.get(id.checked_sub(1)? as usize).map(String::as_str)
    }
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
            if !nic
                .flags
                .contains(getifaddrs::InterfaceFlags::UP | getifaddrs::InterfaceFlags::RUNNING)
            {
                continue;
            }
            let Some(ip) = nic.address.ip_addr().filter(|ip| {
                !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !matches!(ip,IpAddr::V6(v) if v.is_unicast_link_local())
            }) else {
                continue;
            };
            #[cfg(windows)]
            let name = nic.description;
            #[cfg(not(windows))]
            let name = nic.name;
            if name == self.primary {
                result[0].push(ip);
            } else if name == self.secondary {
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
            || [&selection.primary, &selection.secondary]
                .iter()
                .any(|n| n.eq_ignore_ascii_case("PathChord") || n.chars().any(char::is_control))
            || selection.primary == selection.secondary
            || !matches!(
                selection.mode.as_str(),
                "system" | "cold" | "hot" | "aggregate"
            )
            || (selection.mode == "system") != selection.secondary.is_empty()
        {
            return Err(io::Error::other("invalid pair"));
        }
        let addresses = selection.addresses()?;
        if addresses.iter().all(Vec::is_empty) {
            return Err(io::Error::other("links unavailable"));
        }
        let plan = selection.plan(&addresses, 1);
        let host = Arc::new(Host(
            RwLock::new(addresses),
            #[cfg(target_os = "linux")]
            [selection.primary.clone(), selection.secondary.clone()],
        ));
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
        let host = Host(
            RwLock::new(addresses.clone()),
            #[cfg(target_os = "linux")]
            ["a".into(), "b".into()],
        );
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

#[cfg(all(test, target_os = "linux"))]
mod physical {
    use super::*;
    // Run alone with two operator-selected interfaces. No traffic is sent off-host.
    #[tokio::test]
    #[ignore = "requires two active adapters and exclusive network host ownership"]
    async fn live_desktop_links() {
        let links = Links::start().unwrap().unwrap();
        let current = links.selection.addresses().unwrap();
        assert_eq!(outbound::network_plan().unwrap().primary, Some(1));
        for id in [1, 2] {
            if id == 2 {
                // Cold standby only admits the secondary after primary loss.
                if links.selection.mode == "cold" {
                    let early = outbound::with_network(id, outbound::bind_udp("0.0.0.0:0")).await;
                    assert_eq!(early.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
                }
                let update = links.selection.plan(&[vec![], current[1].clone()], 2);
                assert!(outbound::network_changed(&update));
                assert_eq!(outbound::network_plan().unwrap().primary, Some(2));
            }
            let ip = links.host.source(id, true).unwrap().unwrap();
            let socket = outbound::with_network(id, outbound::bind_udp("0.0.0.0:0"))
                .await
                .unwrap();
            assert_eq!(socket.local_addr().unwrap().ip(), ip);
            assert_eq!(
                ip,
                current[id as usize - 1]
                    .iter()
                    .copied()
                    .find(IpAddr::is_ipv4)
                    .unwrap()
            );
        }
        assert!(outbound::network_changed(
            &links.selection.plan(&current, 3)
        ));
        assert_eq!(outbound::network_plan().unwrap().primary, Some(1));
    }
}
