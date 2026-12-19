//! Ordered, conservative projection of a policy snapshot for forwarded packets.
use super::{CompiledMatch, CompiledPolicy, FlowProtocol, Network, ProxySelection};
use crate::{FallbackAction, ListenerId};
use std::collections::BTreeSet;
use std::net::IpAddr;

/// First matching rule wins. No match always requires userspace evaluation.
/// Each populated group is an independent constraint, including GeoIP and CIDRs.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PacketRule {
    pub protocols: BTreeSet<FlowProtocol>,
    pub sources: Vec<(IpAddr, u8)>,
    pub destinations: Vec<(IpAddr, u8)>,
    pub host_ips: Vec<(IpAddr, u8)>,
    pub geo_ips: Vec<(IpAddr, u8)>,
    pub ports: BTreeSet<u16>,
    pub direct: bool,
}

impl Network {
    fn prefix(&self) -> (IpAddr, u8) {
        match *self {
            Self::V4 { network, mask } => (IpAddr::V4(network.into()), mask.count_ones() as u8),
            Self::V6 { network, mask } => (IpAddr::V6(network.into()), mask.count_ones() as u8),
        }
    }
}

impl CompiledPolicy {
    /// The caller must enforce listener bounds and mandatory platform checks.
    /// Stop at the first rule that exceeds the budget. Skipping it could
    /// incorrectly expose a lower priority Direct decision.
    #[must_use]
    pub fn packet_rules(&self, listener: &ListenerId, mut budget: usize) -> Vec<PacketRule> {
        let mut rules = Vec::new();
        let ordered = self.egress_rules.iter().map(|r| (&r.matches, false)).chain(
            self.proxy_rules
                .iter()
                .map(|r| (&r.matches, r.rule.select == ProxySelection::Direct)),
        );
        for (matcher, direct) in ordered {
            let m = &matcher.source;
            if matcher.namespace != listener.namespace()
                || (!m.listener_ids.is_empty() && !m.listener_ids.contains(listener))
            {
                continue;
            }
            let Some(rule) = matcher.project(direct, &mut budget) else {
                return rules;
            };
            rules.push(rule);
        }
        if budget > 0 && self.fallback == FallbackAction::Direct {
            rules.push(PacketRule {
                direct: true,
                ..Default::default()
            });
        }
        rules
    }
}

impl CompiledMatch {
    fn project(&self, direct: bool, budget: &mut usize) -> Option<PacketRule> {
        let m = &self.source;
        *budget = budget.checked_sub(
            1 + self.host_networks.len()
                + self.source_networks.len()
                + self.target_networks.len()
                + m.target_ports.len(),
        )?;
        let mut geo_ips = Vec::new();
        for matcher in &self.geo_ips {
            geo_ips.extend(matcher.positive_prefixes(budget)?);
        }
        if !self.geo_ips.is_empty() && geo_ips.is_empty() {
            return None;
        }
        geo_ips.sort_unstable();
        geo_ips.dedup();
        // Unknown inputs can make a rule match, but cannot prove that it will.
        let certain = m.flow_tags.is_empty()
            && m.authentication_identities.is_empty()
            && m.process_executables.is_empty()
            && self.host_names.is_empty()
            && m.target_geo_sites.is_empty();
        Some(PacketRule {
            protocols: m.protocols.clone(),
            ports: m.target_ports.clone(),
            sources: self.source_networks.iter().map(Network::prefix).collect(),
            destinations: self.target_networks.iter().map(Network::prefix).collect(),
            host_ips: if self.host_names.is_empty() {
                self.host_networks.iter().map(Network::prefix).collect()
            } else {
                Vec::new()
            },
            geo_ips,
            direct: direct && certain,
        })
    }
}
