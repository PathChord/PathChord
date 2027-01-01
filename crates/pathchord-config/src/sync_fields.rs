//! Reviewed inventory of the two pathchord.io/v1 role schemas.
//!
//! Paths are schema paths, never user-supplied dotted keys. Arrays use the
//! same child paths as `config explain`. A map's shape describes its values,
//! not arbitrary further fields. Classify every visited field separately:
//! a portable container never authorizes its descendants. Missing entries,
//! unknown variants and unrepresentable values must block projection.
//!
//! The floor describes the *configuration*, independent of the sync protocol.
//! Start at the v0.2.0 TLS v2 resource model and raise the minimum for later
//! features (v0.3.0, v0.3.5, v0.4.0 and v0.4.2). These are schema floors, not promises
//! about an installed adapter. Local validation and credential checks still apply.

use crate::Role;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    Portable,
    Sensitive,
    Local,
    Secret,
}

pub type MinimumVersion = [u16; 3];

#[derive(Debug)]
pub struct Field {
    pub role: Role,
    pub kind: &'static str,
    pub path: &'static str,
    pub class: Class,
    pub minimum: MinimumVersion,
    /// Signature checked against the role's generated schema in pathchordctl.
    pub shape: &'static str,
    /// Closed scalar feature sets in the canonical schema and format registries.
    pub features: &'static [(&'static str, MinimumVersion)],
}

impl Field {
    /// Arbitrary labels and annotations are string maps. The reserved
    /// display-name annotation additionally needs editor support.
    pub fn map_key_minimum(&self, key: &str) -> Option<MinimumVersion> {
        self.shape.starts_with('{').then(|| {
            if self.path == "metadata.annotations"
                && key == pathchord_policy::DISPLAY_NAME_ANNOTATION
            {
                self.minimum.max([0, 4, 2])
            } else {
                self.minimum
            }
        })
    }

    /// Bare IPv4/IPv6 addresses in network lists were accepted alongside
    /// explicit CIDRs starting in v0.3.5. Check each authored item before
    /// deserialization normalizes it into a host prefix.
    pub fn network_minimum(&self, item: &str) -> Option<MinimumVersion> {
        if !matches!(
            self.path,
            "spec.match.sourceNetworks" | "spec.match.targetNetworks" | "spec.allowedSources"
        ) {
            return None;
        }
        Some(if item.contains('/') {
            self.minimum
        } else {
            self.minimum.max(V035)
        })
    }

    /// Reject unregistered discriminants, even for a known field.
    pub fn feature_minimum(&self, name: &str) -> Option<MinimumVersion> {
        self.features
            .iter()
            .find_map(|&(value, floor)| (value == name).then_some(self.minimum.max(floor)))
    }
}

/// Neither a parent field nor another role can provide an implicit fallback.
pub fn lookup(role: Role, kind: &str, path: &str) -> Option<&'static Field> {
    let index = FIELDS
        .binary_search_by(|f| (f.kind, f.path).cmp(&(kind, path)))
        .ok()?;
    let field = &FIELDS[index];
    (field.role == role).then_some(field)
}

const V02: MinimumVersion = [0, 2, 0];
const V03: MinimumVersion = [0, 3, 0];
const V035: MinimumVersion = [0, 3, 5];
const V04: MinimumVersion = [0, 4, 0];

// Resource<T> has a shared envelope. Classify that envelope per kind,
// including Subscription metadata, before looking at nested fields.
macro_rules! inventory {
    ($($role:ident $kind:literal $envelope:ident {
        $($path:literal $class:ident $version:ident $shape:literal $($features:ident)?;)*
    })*) => {
        pub static FIELDS: &[Field] = &[$(
            inventory!(@field $role $kind "apiVersion" $envelope V02 "string"),
            inventory!(@field $role $kind "kind" $envelope V02 "string"),
            inventory!(@field $role $kind "metadata" $envelope V02 "object"),
            inventory!(@field $role $kind "metadata.annotations" $envelope V02 "{string}={}"),
            inventory!(@field $role $kind "metadata.labels" $envelope V02 "{string}={}"),
            inventory!(@field $role $kind "metadata.name" $envelope V02 "string"),
            inventory!(@field $role $kind "metadata.namespace" $envelope V02 "string=\"default\""),
            inventory!(@field $role $kind "spec" $envelope V02 "object"),
            $(inventory!(@field $role $kind $path $class $version $shape $($features)?),)*
        )*];
    };
    (@field $role:ident $kind:literal $path:literal $class:ident $version:ident $shape:literal $($features:ident)?) => {
        Field {
            role: Role::$role,
            kind: $kind,
            path: $path,
            class: Class::$class,
            minimum: $version,
            shape: $shape,
            features: inventory!(@features $($features)?),
        }
    };
    (@features) => { &[] };
    (@features $list:ident) => { $list };
}

const ACTIONS: &[(&str, MinimumVersion)] = &[("reject", V02), ("direct", V02)];
const AUTH: &[(&str, MinimumVersion)] = &[("required", V02), ("disabled", V02)];
const BACKENDS: &[(&str, MinimumVersion)] = &[("tproxy", V02), ("ebpf", V02)];
const BLOCKED: &[(&str, MinimumVersion)] =
    &[("nxdomain", V02), ("refused", V02), ("servfail", V02)];
const FLOWS: &[(&str, MinimumVersion)] = &[("tcp", V02), ("udp", V02)];
const LISTENERS: &[(&str, MinimumVersion)] = &[
    ("socks5", V02),
    ("http", V02),
    ("mixed", V02),
    ("tproxy", V02),
    ("redirect", V02),
    ("tun", V02),
];
const MODES: &[(&str, MinimumVersion)] = &[("none", V02)];
const MULTIPLEX: &[(&str, MinimumVersion)] = &[("smux", V02), ("yamux", V02), ("h2mux", V02)];
const PACKET: &[(&str, MinimumVersion)] = &[("xudp", V02), ("packetaddr", V02)];
const PLATFORMS: &[(&str, MinimumVersion)] = &[
    ("any", V02),
    ("linux", V02),
    ("windows", V02),
    ("freebsd", V02),
];
const PROTOCOLS: &[(&str, MinimumVersion)] = &[
    ("direct", V02),
    ("http", V02),
    ("https", V02),
    ("socks4", V02),
    ("socks4a", V02),
    ("socks5", V02),
    ("ss", V02),
    ("vless", V02),
    ("vmess", V02),
    ("xtls", V02),
    ("trojan", V02),
    ("hysteria", V02),
    ("hysteria2", V02),
    ("tuic", V02),
    ("wireguard", V02),
    ("ssh", V02),
    ("shadowtls", V02),
    ("anytls", V02),
    ("snell", V02),
];
const PROXY: &[(&str, MinimumVersion)] = &[("direct", V02)];
const REPLICATION: &[(&str, MinimumVersion)] = &[("allowed", V02), ("disabled", V02)];
const ROUTES: &[(&str, MinimumVersion)] = &[
    ("local", V02),
    ("transit", V02),
    ("egress", V02),
    ("blocked", V02),
];
const SCHEDULER: &[(&str, MinimumVersion)] = &[("effectiveCapacityWeighted", V02)];
const SELECT: &[(&str, MinimumVersion)] = &[("any", V02)];
const SOURCES: &[(&str, MinimumVersion)] = &[
    ("static", V02),
    ("clash", V02),
    ("mihomo", V02),
    ("sip008", V02),
    ("auto", V02),
    ("uri", V02),
    ("base64", V02),
    ("v2ray", V02),
    ("sing_box", V02),
    ("sing-box", V02),
    ("singbox", V02),
    ("surge", V02),
    ("quantumult", V02),
    ("quantumult_x", V02),
    ("quantumult-x", V02),
    ("loon", V02),
];
const TRANSPORTS: &[(&str, MinimumVersion)] = &[
    ("tcp", V02),
    ("ws", V02),
    ("grpc", V02),
    ("http", V02),
    ("http1", V02),
    ("h2", V02),
    ("httpupgrade", V02),
    ("quic", V02),
    ("xhttp", V02),
];
const UDP_OVER_TCP: &[(&str, MinimumVersion)] = &[("1", V02), ("2", V02)];

// Each declaration is a field path, class, minimum, shape with any Serde
// default, and optional feature registry. Sort by (kind, path) for lookup.
// Keep every parent explicit. Array items use [shape] and maps use {shape}.
inventory! {
    Ingress "DNSPolicy" Portable {
        "spec.blockedResponse" Portable V02 "string|null=\"refused\"" BLOCKED;
        "spec.cache" Portable V02 "object|null";
        "spec.cache.enabled" Portable V02 "boolean=false";
        "spec.cache.maxEntries" Portable V02 "integer|null";
        "spec.cache.maxTtlSeconds" Portable V02 "integer|null";
        "spec.defaultRoute" Portable V02 "string=\"local\"" ROUTES;
        "spec.egress" Portable V02 "object|null";
        "spec.egress.egressSelector" Portable V02 "object|null";
        "spec.egress.egressSelector.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.egress.egressSelector.labels" Portable V02 "{string}={}";
        "spec.egress.egressSelector.tags" Portable V02 "[string]=[]";
        "spec.egress.proxySelector" Portable V02 "object|null";
        "spec.egress.proxySelector.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.egress.proxySelector.labels" Portable V02 "{string}={}";
        "spec.egress.proxySelector.tags" Portable V02 "[string]=[]";
        "spec.egress.servers" Portable V02 "[string]=[]";
        "spec.local" Portable V02 "object|null";
        "spec.local.servers" Portable V02 "[string]";
        "spec.maxInflight" Portable V02 "integer|null=1024";
        "spec.timeoutSeconds" Portable V02 "integer|null=5";
        "spec.transit" Portable V02 "object|null";
        "spec.transit.egressSelector" Portable V02 "object|null";
        "spec.transit.egressSelector.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.transit.egressSelector.labels" Portable V02 "{string}={}";
        "spec.transit.egressSelector.tags" Portable V02 "[string]=[]";
        "spec.transit.proxySelector" Portable V02 "object|null";
        "spec.transit.proxySelector.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.transit.proxySelector.labels" Portable V02 "{string}={}";
        "spec.transit.proxySelector.tags" Portable V02 "[string]=[]";
        "spec.transit.servers" Portable V02 "[string]=[]";
    }
    Ingress "Egress" Portable {
        "spec.admission" Portable V02 "object";
        "spec.admission.requiredCapabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.capabilities" Portable V02 "object={\"tcp\":false,\"udp\":false}";
        "spec.capabilities.tcp" Portable V02 "boolean=false";
        "spec.capabilities.udp" Portable V02 "boolean=false";
        "spec.endpoints" Portable V02 "[object]|null";
        "spec.endpoints.host" Portable V02 "string";
        "spec.endpoints.port" Portable V02 "integer";
        "spec.host" Portable V02 "string|null";
        "spec.nextPublicKey" Portable V02 "string|null";
        "spec.pathPool" Portable V02 "object";
        "spec.pathPool.minUsablePaths" Portable V02 "integer=1";
        "spec.pathPool.targetUsablePaths" Portable V02 "integer|null=null";
        "spec.port" Portable V02 "integer|null";
        "spec.publicKey" Portable V02 "string";
        "spec.trafficPolicyRef" Portable V02 "string";
        "spec.transit" Portable V02 "object";
        "spec.transit.reject" Portable V02 "object";
        "spec.transit.reject.tags" Portable V02 "[string]=[]";
        "spec.transit.require" Portable V02 "object";
        "spec.transit.require.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.transit.require.labels" Portable V02 "{string}={}";
        "spec.transit.require.tags" Portable V02 "[string]=[]";
    }
    Ingress "EgressRule" Portable {
        "spec.catchAll" Portable V02 "boolean=false";
        "spec.egressRef" Portable V02 "string|null";
        "spec.egressSelector" Portable V02 "object|null";
        "spec.egressSelector.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.egressSelector.labels" Portable V02 "{string}={}";
        "spec.egressSelector.tags" Portable V02 "[string]=[]";
        "spec.match" Portable V02 "object|null";
        "spec.match.authenticationIdentities" Sensitive V02 "[string]=[]";
        "spec.match.flowTags" Portable V02 "[string]=[]";
        "spec.match.listenerRefs" Portable V02 "[string]=[]";
        "spec.match.processExecutables" Local V02 "[string]=[]";
        "spec.match.protocols" Portable V02 "[string]=[]" FLOWS;
        "spec.match.sourceNetworks" Portable V02 "[string]=[]";
        "spec.match.targetGeoIps" Portable V02 "[string]|null=null";
        "spec.match.targetGeoSites" Portable V02 "[string]|null=null";
        "spec.match.targetHosts" Portable V02 "[string]=[]";
        "spec.match.targetNetworks" Portable V035 "[string]=[]";
        "spec.match.targetPorts" Portable V02 "[integer]=[]";
        "spec.mode" Portable V02 "string|null" MODES;
        "spec.order" Portable V02 "integer";
        // Legacy input remains in discovery for diagnostics only.
        "spec.requirements" Local V02 "object|null";
        "spec.requirements.capabilities" Local V02 "[string]=[]" FLOWS;
        "spec.requirements.minUsablePaths" Local V02 "integer=1";
    }
    Egress "EgressService" Local {
        "spec.authorizationDb" Local V02 "string|null";
        "spec.bind" Local V02 "string|null";
        "spec.binds" Local V02 "[string]|null=null";
        "spec.controlSocket" Local V02 "string|null";
        "spec.egressId" Local V02 "string|null";
        "spec.identity" Secret V02 "string|null";
        "spec.maxInboundTargetConnections" Local V02 "integer|null";
        "spec.maxWireBandwidthBps" Local V02 "integer|null";
        "spec.previousIdentityFingerprint" Local V02 "string|null";
        "spec.quotaRemaining" Local V02 "integer|null";
        "spec.remoteDnsOnly" Local V02 "boolean|null";
        "spec.trafficMultiplierBasisPoints" Local V02 "integer|null";
        "spec.web" Local V02 "object|null=null";
        "spec.web.allowedOrigins" Local V02 "[string]=[]";
        "spec.web.bind" Local V02 "string|null";
        "spec.web.manageSync" Local V04 "boolean=false";
        "spec.web.pairingExchangeUrl" Local V03 "string|null";
        "spec.web.protectedTransport" Local V02 "boolean|null";
        "spec.web.tokenFile" Secret V02 "string|null";
    }
    Ingress "FallbackPolicy" Portable {
        "spec.action" Portable V02 "string" ACTIONS;
    }
    Ingress "GeoIpDatabase" Local {
        "spec.path" Local V02 "string";
    }
    Ingress "GeoSiteDatabase" Local {
        "spec.path" Local V02 "string";
    }
    Ingress "IngressService" Local {
        "spec.controlSocket" Local V02 "string|null";
        "spec.credentialsDir" Local V02 "string|null";
        "spec.dataDir" Local V02 "string|null";
        "spec.identity" Secret V02 "string|null";
        "spec.ingressId" Local V02 "string|null";
        "spec.observationStaleAfterSeconds" Local V02 "integer|null";
        "spec.web" Local V02 "object|null";
        "spec.web.allowedOrigins" Local V02 "[string]=[]";
        "spec.web.bind" Local V02 "string|null";
        "spec.web.editResources" Local V04 "boolean=false";
        "spec.web.editRules" Local V03 "boolean=false";
        "spec.web.manageSync" Local V04 "boolean=false";
        "spec.web.protectedTransport" Local V02 "boolean|null";
        "spec.web.tokenFile" Secret V02 "string|null";
    }
    Ingress "Listener" Local {
        "spec.address" Local V02 "string|null=null";
        "spec.allowedSources" Local V02 "[string]=[]";
        "spec.authentication" Local V02 "string|object" AUTH;
        "spec.authentication.credentialsRef" Secret V02 "string|null";
        "spec.authentication.mode" Local V02 "string" AUTH;
        "spec.backend" Local V02 "string=\"tproxy\"" BACKENDS;
        "spec.bind" Local V02 "string|open-object|null";
        "spec.bind.host" Local V02 "string";
        "spec.bind.port" Local V02 "integer";
        "spec.bypass" Local V02 "[string]=[]";
        "spec.flowTags" Local V02 "[string]=[]";
        "spec.interface" Local V02 "string|null=null";
        "spec.kernelRouting" Local V035 "boolean=null";
        "spec.mark" Local V02 "integer|null=null";
        "spec.mtu" Local V02 "integer|null=null";
        "spec.platform" Local V02 "string=\"any\"" PLATFORMS;
        "spec.processMetadata" Local V02 "object|null=null";
        "spec.processMetadata.executable" Local V02 "boolean=false";
        "spec.processMetadata.group" Local V02 "boolean=false";
        "spec.processMetadata.user" Local V02 "boolean=false";
        "spec.protocols" Local V02 "[string]=[]" FLOWS;
        "spec.proxyRef" Local V02 "string|null=null";
        "spec.routeTable" Local V02 "integer|null=null";
        "spec.type" Local V02 "string" LISTENERS;
    }
    Ingress "NodeProbePolicy" Local {
        "spec.intervalSeconds" Local V02 "integer=30";
        "spec.maxConcurrency" Local V02 "integer=8";
        "spec.maxNodesPerBatch" Local V02 "integer=128";
        "spec.target" Local V02 "open-object";
        "spec.target.host" Local V02 "string";
        "spec.target.port" Local V02 "integer";
        "spec.timeoutSeconds" Local V02 "integer=5";
        "spec.windowSize" Local V02 "integer=32";
    }
    Ingress "ProxyRule" Portable {
        "spec.catchAll" Portable V02 "boolean=false";
        "spec.match" Portable V02 "object|null";
        "spec.match.authenticationIdentities" Sensitive V02 "[string]=[]";
        "spec.match.flowTags" Portable V02 "[string]=[]";
        "spec.match.listenerRefs" Portable V02 "[string]=[]";
        "spec.match.processExecutables" Local V02 "[string]=[]";
        "spec.match.protocols" Portable V02 "[string]=[]" FLOWS;
        "spec.match.sourceNetworks" Portable V02 "[string]=[]";
        "spec.match.targetGeoIps" Portable V02 "[string]|null=null";
        "spec.match.targetGeoSites" Portable V02 "[string]|null=null";
        "spec.match.targetHosts" Portable V02 "[string]=[]";
        "spec.match.targetNetworks" Portable V035 "[string]=[]";
        "spec.match.targetPorts" Portable V02 "[integer]=[]";
        "spec.order" Portable V02 "integer";
        "spec.proxy" Portable V02 "string|null" PROXY;
        "spec.require" Portable V02 "object";
        "spec.require.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.require.labels" Portable V02 "{string}={}";
        "spec.require.tags" Portable V02 "[string]=[]";
        "spec.select" Portable V02 "string|object|null" SELECT;
        "spec.select.capabilities" Portable V02 "[string]=[]" FLOWS;
        "spec.select.labels" Portable V02 "{string}={}";
        "spec.select.tags" Portable V02 "[string]=[]";
    }
    Ingress "Subscription" Sensitive {
        "spec.cache" Sensitive V02 "object|null";
        "spec.cache.maxAgeSeconds" Sensitive V02 "integer=86400";
        "spec.cache.path" Local V02 "string";
        "spec.enabled" Sensitive V02 "boolean=true";
        "spec.refresh" Sensitive V02 "object|null";
        "spec.refresh.backoffSeconds" Sensitive V02 "integer=5";
        "spec.refresh.intervalSeconds" Sensitive V02 "integer=3600";
        "spec.refresh.maxAttempts" Sensitive V02 "integer=3";
        "spec.refresh.timeoutSeconds" Sensitive V02 "integer=30";
        "spec.source" Sensitive V02 "object";
        "spec.source.credentialsRef" Sensitive V02 "string|null";
        "spec.source.type" Sensitive V02 "string" SOURCES;
        "spec.source.url" Sensitive V02 "string";
        "spec.source.userAgent" Sensitive V02 "string|null";
    }
    Ingress "TrafficPolicy" Portable {
        "spec.retransmissionReplication" Portable V02 "string" REPLICATION;
        "spec.scheduler" Portable V02 "string=\"effectiveCapacityWeighted\"" SCHEDULER;
        "spec.sessionReplicationBudgetBps" Portable V02 "integer=0";
    }
    Ingress "TransitProxy" Portable {
        "spec.credentialsRef" Sensitive V02 "string|null";
        "spec.host" Portable V02 "string|null";
        "spec.options" Portable V02 "object={\"bindInterface\":null,\"headers\":{},\"multiplex\":null,\"packetEncoding\":null,\"routingMark\":null,\"tcpFastOpen\":null,\"tls\":null,\"transport\":null,\"udp\":null,\"udpOverTcpVersion\":null,\"vmess\":null}";
        "spec.options.bindInterface" Local V02 "string|null=null";
        "spec.options.headers" Sensitive V02 "{string}={}";
        "spec.options.multiplex" Portable V02 "object|null=null";
        "spec.options.multiplex.enabled" Portable V02 "boolean=false";
        "spec.options.multiplex.maxConnections" Portable V02 "integer|null=null";
        "spec.options.multiplex.maxStreams" Portable V02 "integer|null=null";
        "spec.options.multiplex.minStreams" Portable V02 "integer|null=null";
        "spec.options.multiplex.padding" Portable V02 "boolean=false";
        "spec.options.multiplex.protocol" Portable V02 "string|null=null" MULTIPLEX;
        "spec.options.packetEncoding" Portable V02 "string|null=null" PACKET;
        "spec.options.routingMark" Local V02 "integer|null=null";
        "spec.options.tcpFastOpen" Portable V02 "boolean|null=null";
        "spec.options.tls" Portable V02 "object|null=null";
        "spec.options.tls.alpn" Portable V02 "[string]=[]";
        "spec.options.tls.certificateSha256" Portable V02 "string|null";
        "spec.options.tls.certificates" Local V02 "[string]=[]";
        "spec.options.tls.clientCertificates" Local V02 "[string]=[]";
        "spec.options.tls.clientHelloFingerprint" Portable V02 "string|null=null";
        "spec.options.tls.clientKeyField" Sensitive V02 "string|null=null";
        "spec.options.tls.enabled" Portable V02 "boolean=false";
        "spec.options.tls.insecure" Portable V02 "boolean=false";
        "spec.options.tls.reality" Portable V02 "object|null=null";
        "spec.options.tls.reality.publicKey" Portable V02 "string";
        "spec.options.tls.reality.shortId" Sensitive V02 "string";
        "spec.options.tls.serverName" Portable V02 "string|null=null";
        "spec.options.tls.truststore" Local V02 "[string]=[\"system\"]";
        "spec.options.transport" Portable V02 "object|null=null";
        "spec.options.transport.earlyDataHeaderName" Portable V02 "string|null=null";
        "spec.options.transport.headers" Sensitive V02 "{string}={}";
        "spec.options.transport.hosts" Portable V02 "[string]=[]";
        "spec.options.transport.httpRequest" Portable V02 "object|null";
        "spec.options.transport.httpRequest.headerValues" Sensitive V02 "{[string]}";
        "spec.options.transport.httpRequest.method" Portable V02 "string|null";
        "spec.options.transport.httpRequest.paths" Sensitive V02 "[string]";
        "spec.options.transport.maxEarlyDataBytes" Portable V02 "integer|null=null";
        "spec.options.transport.path" Sensitive V02 "string|null=null";
        "spec.options.transport.serviceName" Sensitive V02 "string|null=null";
        "spec.options.transport.type" Portable V02 "string" TRANSPORTS;
        "spec.options.udp" Portable V02 "boolean|null=null";
        "spec.options.udpOverTcpVersion" Portable V02 "integer|null=null" UDP_OVER_TCP;
        "spec.options.vmess" Portable V02 "object|null=null";
        "spec.options.vmess.authenticatedLength" Portable V02 "boolean=false";
        "spec.options.vmess.globalPadding" Portable V02 "boolean=false";
        "spec.port" Portable V02 "integer|null";
        "spec.protocol" Portable V02 "string" PROTOCOLS;
        "spec.source" Portable V02 "object|null";
        "spec.source.subscriptionRef" Portable V02 "string|null";
        "spec.source.type" Portable V02 "string" SOURCES;
        "spec.tags" Portable V02 "[string]=[]";
        "spec.weight" Portable V02 "integer=100";
    }
}

#[cfg(test)]
mod tests {
    use super::{Class, Role, lookup};

    #[test]
    fn source_credentials_and_host_settings_have_distinct_boundaries() {
        use Class::{Local, Portable, Secret, Sensitive};
        use Role::{Egress, Ingress};
        for (role, kind, path, expected) in [
            (Ingress, "Subscription", "metadata.name", Sensitive),
            (Ingress, "Subscription", "spec.source.url", Sensitive),
            (Ingress, "Subscription", "spec.cache.path", Local),
            (
                Ingress,
                "TransitProxy",
                "spec.options.transport.httpRequest.headerValues",
                Sensitive,
            ),
            (Ingress, "TransitProxy", "spec.options.bindInterface", Local),
            (Ingress, "Listener", "spec.bind.host", Local),
            (Ingress, "Egress", "spec.endpoints.host", Portable),
            (Ingress, "IngressService", "spec.web.tokenFile", Secret),
            (Egress, "EgressService", "spec.identity", Secret),
            (Egress, "EgressService", "spec.binds", Local),
        ] {
            assert_eq!(lookup(role, kind, path).unwrap().class, expected);
        }
        for path in [
            "spec.unknown",
            "metadata.name.extra",
            "spec.pathPool.future",
        ] {
            assert!(lookup(Ingress, "Egress", path).is_none());
        }
        assert!(lookup(Egress, "Egress", "spec.publicKey").is_none());
        assert!(lookup(Ingress, "TransitRule", "spec").is_none());
    }

    #[test]
    fn version_floors_follow_field_introductions_and_deny_unknown_variants() {
        let field = |kind, path| lookup(Role::Ingress, kind, path).unwrap();
        assert_eq!(
            field("ProxyRule", "spec.match.targetNetworks").minimum,
            [0, 3, 5]
        );
        assert_eq!(field("Listener", "spec.kernelRouting").minimum, [0, 3, 5]);
        assert_eq!(
            field("IngressService", "spec.web.editResources").minimum,
            [0, 4, 0]
        );
        let networks = field("EgressRule", "spec.match.sourceNetworks");
        assert_eq!(networks.network_minimum("192.0.2.0/24"), Some([0, 2, 0]));
        assert_eq!(networks.network_minimum("192.0.2.1"), Some([0, 3, 5]));
        let annotations = field("Egress", "metadata.annotations");
        assert_eq!(
            annotations.map_key_minimum("pathchord.io/display-name"),
            Some([0, 4, 2])
        );
        assert_eq!(
            annotations.map_key_minimum("custom.example/name"),
            Some([0, 2, 0])
        );
        let protocol = field("TransitProxy", "spec.protocol");
        assert_eq!(protocol.feature_minimum("vless"), Some([0, 2, 0]));
        assert_eq!(protocol.feature_minimum("future"), None);
    }
}
