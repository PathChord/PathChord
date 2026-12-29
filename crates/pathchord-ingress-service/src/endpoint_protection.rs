//! Keep transparent capture exclusions synchronized with their owning publishers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use pathchord_ingress::ProtectedEndpointSet;
use pathchord_policy::{ListenerKind, PolicyConfig, SubscriptionConfig, SubscriptionSourceType};
use pathchord_transit::{DynamicNodeState, DynamicTransitSnapshot};
use tokio::sync::watch;
use tokio::task::JoinSet;

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Destination {
    Address(SocketAddr),
    Hostname(String, u16),
    #[cfg(feature = "standalone")]
    LocalInterfaces {
        port: u16,
        ipv4: bool,
        ipv6: bool,
    },
}

impl Destination {
    fn new(host: &str, port: u16) -> Self {
        let host = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host);
        match host.parse() {
            Ok(ip) => Self::Address(SocketAddr::new(ip, port)),
            Err(_) => Self::Hostname(host.to_owned(), port),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Source {
    Configured,
    Subscriptions,
    Adapters,
    #[cfg(feature = "standalone")]
    Web,
}

#[derive(Default)]
struct Registry {
    sources: BTreeMap<Source, BTreeSet<Destination>>,
    resolved: BTreeMap<Destination, BTreeSet<SocketAddr>>,
}

impl Registry {
    fn publish(&self, target: &ProtectedEndpointSet) {
        let mut endpoints = BTreeSet::new();
        let mut pending = false;
        for destination in self.sources.values().flatten() {
            match destination {
                Destination::Address(address) => {
                    endpoints.insert(*address);
                }
                unresolved => match self.resolved.get(unresolved) {
                    Some(addresses) => endpoints.extend(addresses),
                    None => pending = true,
                },
            }
        }
        #[cfg(feature = "standalone")]
        let ipv4_wildcard_port = self
            .sources
            .get(&Source::Web)
            .into_iter()
            .flatten()
            .find_map(|d| {
                if let Destination::LocalInterfaces {
                    port, ipv4: true, ..
                } = d
                {
                    Some(*port)
                } else {
                    None
                }
            });
        #[cfg(not(feature = "standalone"))]
        let ipv4_wildcard_port = None;
        target.publish(endpoints, pending, ipv4_wildcard_port);
    }
}

#[derive(Clone)]
pub(super) struct EndpointProtection {
    capture: bool,
    pub(super) endpoints: ProtectedEndpointSet,
    registry: Arc<Mutex<Registry>>,
    changed: watch::Sender<()>,
}

impl EndpointProtection {
    pub(super) fn new(policy: &PolicyConfig) -> Self {
        let capture = policy.listeners.iter().any(|listener| {
            matches!(
                listener.kind,
                ListenerKind::Tproxy | ListenerKind::Redirect | ListenerKind::Tun
            )
        });
        Self::with_capture(capture)
    }

    fn with_capture(capture: bool) -> Self {
        Self {
            capture,
            endpoints: ProtectedEndpointSet::default(),
            registry: Arc::default(),
            changed: watch::channel(()).0,
        }
    }

    /// Each owner replaces only its own destinations. No writer can reinstall
    /// a stale copy of another producer's inventory.
    fn replace(&self, source: Source, destinations: BTreeSet<Destination>) {
        let mut registry = self
            .registry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if registry.sources.get(&source) == Some(&destinations) {
            return;
        }
        registry.sources.insert(source, destinations);
        let Registry { resolved, sources } = &mut *registry;
        resolved.retain(|destination, _| sources.values().any(|set| set.contains(destination)));
        registry.publish(&self.endpoints);
        self.changed.send_replace(());
    }

    pub(super) fn configure(&self, policy: &PolicyConfig) {
        if !self.capture {
            return;
        }
        let mut destinations: BTreeSet<_> = policy
            .egresses
            .iter()
            .flat_map(|egress| &egress.endpoints)
            .chain(
                policy
                    .transit_proxies
                    .iter()
                    .filter(|p| p.protocol != "direct")
                    .map(|p| &p.endpoint),
            )
            .map(|ep| Destination::new(&ep.host, ep.port))
            .collect();
        if let Some(dns) = &policy.dns_policy {
            destinations.extend(
                dns.local
                    .iter()
                    .flat_map(|local| &local.servers)
                    .chain(&dns.transit_servers)
                    .chain(&dns.egress_servers)
                    .map(|ep| Destination::new(&ep.host, ep.port)),
            );
        }
        self.replace(Source::Configured, destinations);
    }

    pub(super) fn subscriptions(&self, subscriptions: &[SubscriptionConfig]) {
        if !self.capture {
            return;
        }
        let destinations = subscriptions
            .iter()
            .filter(|s| s.enabled && s.source.source_type != SubscriptionSourceType::Static)
            .filter_map(|s| url::Url::parse(&s.source.url).ok())
            .filter_map(|url| {
                Some(Destination::new(
                    url.host_str()?,
                    url.port_or_known_default()?,
                ))
            })
            .collect();
        self.replace(Source::Subscriptions, destinations);
    }

    pub(super) fn adapters(&self, snapshot: &DynamicTransitSnapshot) {
        if !self.capture {
            return;
        }
        self.replace(
            Source::Adapters,
            snapshot
                .nodes
                .values()
                .filter(|n| {
                    !matches!(n.state, DynamicNodeState::Unavailable(_))
                        && n.config.protocol != "direct"
                })
                .map(|n| Destination::new(&n.config.endpoint.host, n.config.endpoint.port))
                .collect(),
        );
    }

    #[cfg(feature = "standalone")]
    pub(super) fn web(&self, address: SocketAddr, accepts_ipv4: bool) {
        let destination = if address.ip().is_unspecified() && self.capture {
            Destination::LocalInterfaces {
                port: address.port(),
                ipv4: accepts_ipv4,
                ipv6: address.is_ipv6(),
            }
        } else {
            Destination::Address(address)
        };
        self.replace(Source::Web, BTreeSet::from([destination]));
    }

    /// Resolve outside the publication lock. A registry change interrupts
    /// obsolete lookups. Only the current inventory may release capture.
    pub(super) async fn run(&self, mut shutdown: watch::Receiver<bool>) {
        if !self.capture {
            super::wait_for_shutdown(shutdown).await;
            return;
        }
        let mut changed = self.changed.subscribe();
        let mut networks = pathchord_transit::outbound::network_changes();
        let mut previous = pathchord_transit::outbound::network_plan();
        loop {
            changed.borrow_and_update();
            let current = networks.as_mut().map(|watch| *watch.borrow_and_update());
            if current != previous {
                // A hostname can resolve to a different address after a handoff.
                // Block capture until we have a complete, current protection set.
                previous = current;
                let mut registry = self
                    .registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                registry.resolved.clear();
                registry.publish(&self.endpoints);
            }
            let hosts: BTreeSet<_> = self
                .registry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .sources
                .values()
                .flatten()
                .filter(|d| !matches!(d, Destination::Address(_)))
                .cloned()
                .collect();
            let results = tokio::select! {
                _ = shutdown.changed() => return,
                _ = changed.changed() => continue,
                _ = super::network_change(&mut networks) => continue,
                result = resolve(hosts) => result,
            };
            let pending = {
                let mut registry = self
                    .registry
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if changed.has_changed().unwrap_or(true)
                    || current != pathchord_transit::outbound::network_plan()
                {
                    continue;
                }
                registry.resolved = results;
                registry.publish(&self.endpoints);
                self.endpoints.resolution_pending()
            };
            let interval = if pending {
                Duration::from_secs(1)
            } else {
                Duration::from_secs(60)
            };
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = changed.changed() => (),
                _ = super::network_change(&mut networks) => (),
                () = tokio::time::sleep(interval) => (),
            }
        }
    }
}

async fn resolve(hosts: BTreeSet<Destination>) -> BTreeMap<Destination, BTreeSet<SocketAddr>> {
    let mut pending = hosts.into_iter();
    let mut lookups = JoinSet::new();
    let mut resolved = BTreeMap::new();
    loop {
        while lookups.len() < 16 {
            let Some(destination) = pending.next() else {
                break;
            };
            lookups.spawn(async move {
                let addresses: BTreeSet<SocketAddr> = match &destination {
                    Destination::Hostname(host, port) => tokio::time::timeout(
                        Duration::from_secs(5),
                        pathchord_transit::outbound::lookup_host((host.as_str(), *port)),
                    )
                    .await
                    .ok()?
                    .ok()?
                    .collect(),
                    #[cfg(feature = "standalone")]
                    Destination::LocalInterfaces { port, ipv4, ipv6 } => {
                        let (port, ipv4, ipv6) = (*port, *ipv4, *ipv6);
                        tokio::task::spawn_blocking(move || wildcard_addresses(port, ipv4, ipv6))
                            .await
                            .ok()?
                            .ok()?
                    }
                    Destination::Address(_) => return None,
                };
                (!addresses.is_empty()).then_some((destination, addresses))
            });
        }
        match lookups.join_next().await {
            Some(Ok(Some((key, addresses)))) => {
                resolved.insert(key, addresses);
            }
            Some(_) => {}
            None => return resolved,
        }
    }
}

#[cfg(feature = "standalone")]
fn wildcard_addresses(port: u16, ipv4: bool, ipv6: bool) -> std::io::Result<BTreeSet<SocketAddr>> {
    let mut addresses = BTreeSet::new();
    for interface in getifaddrs::getifaddrs()? {
        let Some(ip) = interface.address.ip_addr() else {
            continue;
        };
        if ip.is_unspecified() || (ip.is_ipv4() && !ipv4) || (ip.is_ipv6() && !ipv6) {
            continue;
        }
        addresses.insert(SocketAddr::new(ip, port));
        if let std::net::IpAddr::V6(ip) = ip
            && ip.is_unicast_link_local()
            && let Some(scope) = interface.index
        {
            addresses.insert(SocketAddr::V6(std::net::SocketAddrV6::new(
                ip, port, 0, scope,
            )));
        }
    }
    Ok(addresses)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pathchord_policy::{SubscriptionId, SubscriptionSource};

    fn source(url: &str) -> SubscriptionConfig {
        SubscriptionConfig {
            id: SubscriptionId::new("source"),
            enabled: true,
            source: SubscriptionSource {
                source_type: SubscriptionSourceType::Clash,
                url: url.to_owned(),
                credentials_ref: None,
                user_agent: None,
            },
            refresh: Default::default(),
            cache: None,
        }
    }

    #[tokio::test]
    async fn web_protection_survives_static_changes_and_subscription_refreshes() {
        let protection = EndpointProtection::with_capture(true);
        #[cfg(feature = "standalone")]
        let web = "127.0.0.1:50001".parse().unwrap();
        let proxy = "192.0.2.3:443".parse().unwrap();
        let removed = "192.0.2.1:8080".parse().unwrap();
        #[cfg(feature = "standalone")]
        protection.web(web, true);
        protection.replace(
            Source::Adapters,
            BTreeSet::from([Destination::Address(proxy)]),
        );
        protection.subscriptions(&[source("http://192.0.2.1:8080/")]);
        protection.configure(&PolicyConfig::default());
        assert_eq!(
            protection.endpoints.snapshot(),
            BTreeSet::from([
                #[cfg(feature = "standalone")]
                web,
                proxy,
                removed
            ])
        );
        protection.subscriptions(&[source("https://localhost/")]);
        assert!(protection.endpoints.resolution_pending());
        let unrelated = "192.0.2.222:9000".parse().unwrap();
        assert!(protection.endpoints.contains(&unrelated));
        let (stop, shutdown) = watch::channel(false);
        let task = {
            let protection = protection.clone();
            tokio::spawn(async move { protection.run(shutdown).await })
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while protection.endpoints.resolution_pending() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        #[cfg(feature = "standalone")]
        assert!(protection.endpoints.contains(&web));
        assert!(protection.endpoints.contains(&proxy));
        assert!(!protection.endpoints.contains(&removed));
        assert!(!protection.endpoints.contains(&unrelated));
        assert!(
            protection
                .endpoints
                .snapshot()
                .iter()
                .any(|ep| ep.ip().is_loopback() && ep.port() == 443)
        );
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[cfg(feature = "standalone")]
    #[tokio::test]
    async fn wildcard_excludes_only_local_interfaces_on_the_gateway_port_after_refresh() {
        let protection = EndpointProtection::with_capture(true);
        let (stop, shutdown) = watch::channel(false);
        protection.web("0.0.0.0:50001".parse().unwrap(), true);
        let task = {
            let protection = protection.clone();
            tokio::spawn(async move { protection.run(shutdown).await })
        };
        for url in ["http://127.0.0.1:8080/", "https://localhost/"] {
            protection.subscriptions(&[source(url)]);
            tokio::time::timeout(Duration::from_secs(5), async {
                while protection.endpoints.resolution_pending() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert!(
                protection
                    .endpoints
                    .contains(&"127.0.0.1:50001".parse().unwrap())
            );
            assert!(
                protection
                    .endpoints
                    .contains(&"127.0.0.2:50001".parse().unwrap())
            );
            assert!(
                !protection
                    .endpoints
                    .contains(&"192.0.2.9:50001".parse().unwrap())
            );
            assert!(
                !protection
                    .endpoints
                    .contains(&"127.0.0.1:50002".parse().unwrap())
            );
        }
        stop.send(true).unwrap();
        task.await.unwrap();
    }

    #[test]
    fn explicit_listeners_and_static_or_disabled_subscriptions_need_no_resolution() {
        let remote = source("https://unresolved.invalid/");
        let explicit = EndpointProtection::new(&PolicyConfig::default());
        explicit.subscriptions(std::slice::from_ref(&remote));
        assert!(!explicit.endpoints.resolution_pending());
        let captured = EndpointProtection::with_capture(true);
        let mut local = source("");
        local.source.source_type = SubscriptionSourceType::Static;
        let mut disabled = remote;
        disabled.enabled = false;
        captured.subscriptions(&[local, disabled]);
        assert!(!captured.endpoints.resolution_pending());
    }
}
