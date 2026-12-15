//! Per-profile, device-local overrides. The caller supplies already observed
//! facts and retains the original destination when opening the selected flow.

use super::*;
use crate::{ResourceIdentity, config, geodata};
use serde::{Deserialize, Serialize};

const MAX_RULES: usize = 128;
const MAX_ALTERNATIVES: usize = 64;

/// Device storage only. These fields are deliberately outside portable YAML.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DeviceRule {
    pub id: String,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub apps: Vec<String>,
    #[serde(default)]
    pub hosts: Vec<String>,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default = "any_protocol")]
    pub protocol: String,
    #[serde(default)]
    pub geo_ips: Vec<String>,
    #[serde(default)]
    pub geo_sites: Vec<String>,
    pub action: String,
    #[serde(default)]
    pub targets: Vec<String>,
}

fn enabled() -> bool {
    true
}

fn any_protocol() -> String {
    "any".into()
}

/// Errors contain no package names, destinations or database contents.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DeviceRouteError {
    #[error("too many device rules")]
    TooManyRules,
    #[error("invalid device rule {index} field {field}")]
    InvalidRule { index: usize, field: &'static str },
    #[error("invalid device geographic database or set")]
    Geodata,
}

impl From<GeodataError> for DeviceRouteError {
    fn from(_: GeodataError) -> Self {
        Self::Geodata
    }
}

#[derive(Debug, Clone)]
struct CompiledRule {
    source: DeviceRule,
    networks: Vec<Network>,
    geo_ips: Vec<GeoIpMatcher>,
    geo_sites: Vec<GeoSiteMatcher>,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceRoutes {
    rules: Vec<CompiledRule>,
    needs_apps: bool,
    needs_domains: bool,
}

fn valid_package(package: &str) -> bool {
    package.len() <= 255
        && package.split('.').all(|segment| {
            segment
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphabetic)
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
}

fn domain(name: &str) -> Option<&str> {
    let name = name.strip_suffix('.').unwrap_or(name);
    (name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|part| {
            (1..=63).contains(&part.len())
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        }))
    .then_some(name)
}

fn valid_target(id: &str) -> bool {
    let resource = ResourceIdentity::from_id(id);
    !resource.namespace.is_empty()
        && !resource.name.is_empty()
        && resource
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        && !id.chars().any(char::is_control)
        && resource.is_representable()
        && resource.into_id() == id
}

impl DeviceRule {
    fn validate(&mut self, index: usize) -> Result<Vec<Network>, DeviceRouteError> {
        let invalid = |field| DeviceRouteError::InvalidRule { index, field };
        for (field, count) in [
            ("apps", self.apps.len()),
            ("hosts", self.hosts.len()),
            ("networks", self.networks.len()),
            ("ports", self.ports.len()),
            ("geoIps", self.geo_ips.len()),
            ("geoSites", self.geo_sites.len()),
            ("targets", self.targets.len()),
        ] {
            if count > MAX_ALTERNATIVES {
                return Err(invalid(field));
            }
        }
        if !matches!(self.protocol.as_str(), "any" | "tcp" | "udp") {
            return Err(invalid("protocol"));
        }
        if self.apps.iter().any(|s| !valid_package(s)) {
            return Err(invalid("apps"));
        }
        if self.ports.contains(&0) {
            return Err(invalid("ports"));
        }
        for host in &mut self.hosts {
            if domain(host.strip_prefix("*.").unwrap_or(host)).is_none() {
                return Err(invalid("hosts"));
            }
            if host.ends_with('.') {
                host.pop();
            }
            host.make_ascii_lowercase();
        }
        for value in &mut self.geo_ips {
            let (name, None) = geodata::reference(value).map_err(|_| invalid("geoIps"))? else {
                return Err(invalid("geoIps"));
            };
            *value = name;
        }
        for value in &mut self.geo_sites {
            geodata::reference(value).map_err(|_| invalid("geoSites"))?;
            value.make_ascii_lowercase();
        }
        let count_valid = match self.action.as_str() {
            "direct" | "reject" => self.targets.is_empty(),
            "proxy" | "egress" => self.targets.len() == 1,
            "group" => !self.targets.is_empty(),
            _ => return Err(invalid("action")),
        };
        if !count_valid || self.targets.iter().any(|s| !valid_target(s)) {
            return Err(invalid("targets"));
        }
        self.networks
            .iter()
            .map(|text| {
                if let Ok(ip) = text.parse::<IpAddr>() {
                    return Ok(match ip {
                        IpAddr::V4(v4) => Network::V4 {
                            network: v4.into(),
                            mask: u32::MAX,
                        },
                        IpAddr::V6(v6) => Network::V6 {
                            network: v6.into(),
                            mask: u128::MAX,
                        },
                    });
                }
                if text.contains('+') {
                    return Err(invalid("networks"));
                }
                Network::parse(text).ok_or_else(|| invalid("networks"))
            })
            .collect()
    }
}

impl DeviceRoutes {
    pub fn compile(
        rules: Vec<DeviceRule>,
        geoip: Option<&[u8]>,
        geosite: Option<&[u8]>,
    ) -> Result<Self, DeviceRouteError> {
        if rules.len() > MAX_RULES {
            return Err(DeviceRouteError::TooManyRules);
        }
        let mut result = Self::default();
        let mut ids = BTreeSet::new();
        for (index, mut source) in rules.into_iter().enumerate() {
            if !config::valid_spec_identifier(&source.id) || !ids.insert(source.id.clone()) {
                return Err(DeviceRouteError::InvalidRule { index, field: "id" });
            }
            let networks = source.validate(index)?;
            result.needs_apps |= source.enabled && !source.apps.is_empty();
            result.needs_domains |=
                source.enabled && (!source.hosts.is_empty() || !source.geo_sites.is_empty());
            result.rules.push(CompiledRule {
                source,
                networks,
                geo_ips: vec![],
                geo_sites: vec![],
            });
        }
        // Compiled indexes are shared across rules. Drop each decoded data
        // source before loading the next, keeping one aggregate index budget.
        let mut budget = CompileBudget::default();
        {
            let db = geoip.map(GeoIpDatabase::decode).transpose()?;
            let mut cache = BTreeMap::new();
            for rule in result.rules.iter_mut().filter(|r| r.source.enabled) {
                for set in &rule.source.geo_ips {
                    if !cache.contains_key(set) {
                        let matcher = db
                            .as_ref()
                            .ok_or(DeviceRouteError::Geodata)?
                            .compile_with_budget(set, &mut budget)?;
                        cache.insert(set.clone(), matcher);
                    }
                    rule.geo_ips.push(cache[set].clone());
                }
            }
        }
        {
            let db = geosite.map(GeoSiteDatabase::decode).transpose()?;
            let mut cache = BTreeMap::new();
            for rule in result.rules.iter_mut().filter(|r| r.source.enabled) {
                for set in &rule.source.geo_sites {
                    if !cache.contains_key(set) {
                        let matcher = db
                            .as_ref()
                            .ok_or(DeviceRouteError::Geodata)?
                            .compile_with_budget(set, &mut budget)?;
                        cache.insert(set.clone(), matcher);
                    }
                    rule.geo_sites.push(cache[set].clone());
                }
            }
        }
        Ok(result)
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    #[must_use]
    pub fn needs_apps(&self) -> bool {
        self.needs_apps
    }

    #[must_use]
    pub fn needs_domains(&self) -> bool {
        self.needs_domains
    }

    #[must_use]
    pub fn rule(&self, index: usize) -> &DeviceRule {
        &self.rules[index].source
    }

    /// The index is in the original list, including disabled entries.
    #[must_use]
    pub fn first_match(
        &self,
        ctx: &PolicyContext,
        apps: &[String],
        hint: Option<&str>,
    ) -> Option<usize> {
        let (ip, host) = match &ctx.target.host {
            TargetHost::Ip(ip) => (Some(*ip), hint),
            TargetHost::Hostname(name) => (None, Some(name.as_str())),
        };
        let host = host
            .filter(|_| self.needs_domains)
            .and_then(domain)
            .map(str::to_ascii_lowercase);
        let protocol = match ctx.protocol {
            FlowProtocol::Tcp => "tcp",
            FlowProtocol::Udp => "udp",
        };
        self.rules.iter().position(|compiled| {
            let rule = &compiled.source;
            rule.enabled
                && (rule.protocol == "any" || rule.protocol == protocol)
                && (rule.ports.is_empty() || rule.ports.contains(&ctx.target.port))
                && (rule.apps.is_empty()
                    || (!apps.is_empty() && apps.iter().all(|a| rule.apps.contains(a))))
                && (compiled.networks.is_empty()
                    || ip
                        .is_some_and(|addr| compiled.networks.iter().any(|net| net.contains(addr))))
                && (compiled.geo_ips.is_empty()
                    || compiled.geo_ips.iter().any(|set| set.matches(ip)))
                && (rule.hosts.is_empty()
                    || host.as_deref().is_some_and(|name| {
                        rule.hosts.iter().any(|pattern| {
                            if let Some(suffix) = pattern.strip_prefix('*') {
                                name.ends_with(suffix)
                            } else {
                                name == pattern
                            }
                        })
                    }))
                && (compiled.geo_sites.is_empty()
                    || host
                        .as_deref()
                        .is_some_and(|name| compiled.geo_sites.iter().any(|set| set.matches(name))))
        })
    }
}

impl CompiledPolicy {
    /// Called only after an override matched. No candidate means refusal,
    /// even if the portable policy would otherwise permit Direct.
    #[must_use]
    pub fn evaluate_device(
        &self,
        ctx: &PolicyContext,
        runtime: &RuntimeCatalog,
        rule: &DeviceRule,
    ) -> Evaluation {
        let generation = self.generation;
        let reject = |reason| Evaluation::Reject { generation, reason };
        let namespace = ctx.listener_id.namespace();
        let id = RuleId::in_namespace(namespace, &rule.id);
        match rule.action.as_str() {
            "direct" => Evaluation::Direct { generation },
            "reject" => reject(RejectReason::DeviceRule),
            "egress" if rule.targets.len() == 1 => {
                let target = EgressId::new(&rule.targets[0]);
                if target.namespace() != namespace {
                    return reject(RejectReason::DeviceExitUnavailable);
                }
                let selected = EgressRule {
                    id: id.clone(),
                    matches: FlowMatch::default(),
                    egress: EgressSelection::Id(target),
                    min_usable_paths: 1,
                    required_capabilities: BTreeSet::new(),
                };
                match self.egress_candidates(&selected, ctx, runtime) {
                    Ok(candidates) if !candidates.is_empty() => {
                        Evaluation::Route(RoutePlan::Egress(EgressRoutePlan {
                            generation,
                            egress_rule_id: id,
                            candidates,
                        }))
                    }
                    Ok(_) => reject(RejectReason::DeviceExitUnavailable),
                    Err(reason) => reject(reason),
                }
            }
            "proxy" | "group" => {
                let selected = ProxyRule {
                    id,
                    matches: FlowMatch::default(),
                    require: Selector::default(),
                    select: ProxySelection::Any,
                };
                match self.ordinary_proxy_candidate(&selected, ctx, runtime, |proxy| {
                    !proxy.protocol.eq_ignore_ascii_case("direct")
                        && rule.targets.iter().any(|t| t == proxy.id.as_str())
                }) {
                    Ok(Some(plan)) => Evaluation::Route(RoutePlan::Proxy(plan)),
                    Ok(None) => reject(RejectReason::DeviceExitUnavailable),
                    Err(reason) => reject(reason),
                }
            }
            _ => reject(RejectReason::DeviceExitUnavailable),
        }
    }
}
