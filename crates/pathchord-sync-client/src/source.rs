//! One local source binding. Deadlines use monotonic time supplied by the host.
//! The host owns active routing snapshots, credentials and the per-source
//! reconciliation transaction. None of these settings is a sync resource.
use pathchord_sync_protocol::jcs::parse_strict;
use reqwest::{Client, Proxy, StatusCode, header, redirect, retry};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    num::NonZeroU64,
    time::Duration,
};
use thiserror::Error;
use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum Error {
    #[error("remote precondition changed")]
    Conflict,
    #[error("invalid source or proxy endpoint")]
    Endpoint,
    #[error("a server is already bound to this Namespace")]
    AlreadyBound,
    #[error("configured route unavailable")]
    Unavailable,
    #[error("recursive source route")]
    Loop,
    #[error("transfer outside source policy")]
    Direction,
    #[error("source check not due")]
    NotDue,
    #[error("source access must be reconciled")]
    Access,
    #[error("server rejected request")]
    Rejected,
    #[error("invalid server response")]
    Response,
    #[error("retryable connection or service failure")]
    Transient(Option<Duration>),
}

/// An origin or proxy never contains a credential. Canonicalize before
/// comparing destinations, including default ports and IP literals.
fn endpoint(raw: &str, schemes: &[&str]) -> Result<Url, Error> {
    let url = Url::parse(raw).map_err(|_| Error::Endpoint)?;
    if !schemes.contains(&url.scheme())
        || url.host().is_none()
        || url.port() == Some(0)
        || !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || raw.contains(['@', '\\'])
        || raw.chars().any(char::is_whitespace)
    {
        return Err(Error::Endpoint);
    }
    Ok(url)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProxyEndpoint(Url);
impl ProxyEndpoint {
    pub fn parse(raw: &str) -> Result<Self, Error> {
        let mut url = endpoint(raw, &["http", "socks5", "socks5h"])?;
        if url.scheme() != "http" {
            // Resolve the Sync Server at the proxy, never by direct DNS.
            // Non-special URL schemes retain non-canonical IP spellings.
            // Normalize them before comparing against local listeners.
            let host =
                Host::parse(url.host_str().ok_or(Error::Endpoint)?).map_err(|_| Error::Endpoint)?;
            url = Url::parse(&format!("socks5h://{host}:{}", url.port().unwrap_or(1080)))
                .map_err(|_| Error::Endpoint)?;
        }
        Ok(Self(url))
    }
}
impl TryFrom<String> for ProxyEndpoint {
    type Error = Error;
    fn try_from(value: String) -> Result<Self, Error> {
        Self::parse(&value)
    }
}
impl From<ProxyEndpoint> for String {
    fn from(value: ProxyEndpoint) -> Self {
        value.0.into()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Route {
    #[default]
    Direct,
    System,
    Proxy(ProxyEndpoint),
    Ingress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Pull,
    Push,
    Bidirectional,
    Manual,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Selector {
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "dimension"
    )]
    pub kinds: Option<BTreeSet<String>>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "dimension"
    )]
    pub namespaces: Option<BTreeSet<String>>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "dimension"
    )]
    pub names: Option<BTreeSet<String>>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub labels: BTreeMap<String, String>,
}
// A present null selector dimension must not become an unrestricted field.
fn dimension<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<BTreeSet<String>>, D::Error> {
    BTreeSet::deserialize(d).map(Some)
}
impl Selector {
    pub fn matches(&self, resource: &Value) -> bool {
        let meta = &resource["metadata"];
        [
            (&self.kinds, &resource["kind"]),
            (&self.namespaces, &meta["namespace"]),
            (&self.names, &meta["name"]),
        ]
        .into_iter()
        .all(|(allowed, value)| {
            value.as_str().is_some_and(|s| {
                !s.is_empty() && allowed.as_ref().is_none_or(|set| set.contains(s))
            })
        }) && self
            .labels
            .iter()
            .all(|(key, v)| meta["labels"][key].as_str() == Some(v))
    }
}

fn default_interval() -> NonZeroU64 {
    NonZeroU64::new(300).unwrap()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    pub origin: String,
    pub namespace_id: String,
    pub direction: Direction,
    #[serde(default)]
    pub route: Route,
    #[serde(default = "default_interval")]
    pub interval_seconds: NonZeroU64,
    #[serde(default)]
    pub include: Selector,
    #[serde(default)]
    pub exclude: Vec<Selector>,
}

/// A live authenticated grant. An empty intersection is distinct from an
/// unrestricted grant. The latter uses Selector::default().
pub struct Access {
    pub scope: Option<Selector>,
    pub writable: bool,
}

impl Access {
    /// Decode the authenticated /access response. The server represents
    /// an effective empty intersection with null and unrestricted access
    /// with an omitted scope. Neither case grants offline signing authority.
    pub fn from_api(response: &Value) -> Result<Self, Error> {
        let grant = &response["grant"];
        let writable = match grant["permission"].as_str() {
            Some("write" | "admin") => true,
            Some("read") => false,
            _ => return Err(Error::Response),
        };
        let scope = match grant.get("scope") {
            None => Some(Selector::default()),
            Some(Value::Null) => None,
            Some(v) if v.as_object().is_some_and(|map| !map.is_empty()) => {
                Some(serde_json::from_value(v.clone()).map_err(|_| Error::Response)?)
            }
            _ => return Err(Error::Response),
        };
        Ok(Self { scope, writable })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trigger {
    Scheduled,
    Check,
    Pull,
    Push,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    LocalEdit,
    ImportedOrLocalized,
    /// A user explicitly selected this resource and reviewed its projection
    /// and credential policy for this specific destination.
    ReviewedRepublication,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Ready,
    Backoff { failures: u8 },
    AccessLost,
    Blocked,
}

/// One active origin per stable Namespace UUID. Restoring a second
/// binding needs the separate explicit migration procedure.
#[derive(Default)]
pub struct Sources(BTreeMap<String, Source>);
impl Sources {
    pub fn bind(&mut self, settings: Settings) -> Result<(), Error> {
        let source = Source::new(settings)?;
        let key = source.settings.namespace_id.clone();
        if self.0.contains_key(&key) {
            return Err(Error::AlreadyBound);
        }
        self.0.insert(key, source);
        Ok(())
    }
    pub fn get_mut(&mut self, namespace: &str) -> Option<&mut Source> {
        self.0.get_mut(namespace)
    }
    pub fn due(&self, now: Duration) -> impl Iterator<Item = &str> {
        self.0
            .iter()
            .filter(move |(_, s)| s.next.is_some_and(|due| due <= now))
            .map(|(ns, _)| ns.as_str())
    }
    pub fn network_recovered(&mut self, now: Duration) {
        for source in self.0.values_mut() {
            source.network_recovered(now);
        }
    }
}

pub struct Source {
    settings: Settings,
    origin: Url,
    next: Option<Duration>,
    last_success: Option<Duration>,
    status: Status,
    retry_after: Duration,
}
impl Source {
    pub fn new(mut settings: Settings) -> Result<Self, Error> {
        let origin = endpoint(&settings.origin, &["https"])?;
        let ns = &settings.namespace_id;
        if ns.len() != 36
            || !ns.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
            })
        {
            return Err(Error::Endpoint);
        }
        settings.origin = origin.origin().ascii_serialization();
        let next = (settings.direction != Direction::Manual).then_some(Duration::ZERO);
        Ok(Self {
            settings,
            origin,
            next,
            last_success: None,
            status: Status::Ready,
            retry_after: Duration::ZERO,
        })
    }
    pub fn settings(&self) -> &Settings {
        &self.settings
    }
    pub fn status(&self) -> Status {
        self.status
    }
    pub fn next_check(&self) -> Option<Duration> {
        self.next
    }
    pub fn last_success(&self) -> Option<Duration> {
        self.last_success
    }

    pub fn network_recovered(&mut self, now: Duration) {
        if self.next.is_some() {
            self.next = Some(now.max(self.retry_after));
        }
    }

    /// Only one attempt per binding. Each attempt starts without a grant
    /// or a reconciled remote state, even on network recovery.
    pub fn begin(&mut self, trigger: Trigger, now: Duration) -> Result<Attempt<'_>, Error> {
        if now < self.retry_after
            || (trigger == Trigger::Scheduled && self.next.is_none_or(|due| now < due))
        {
            return Err(Error::NotDue);
        }
        let (pull, push) = match (trigger, self.settings.direction) {
            (Trigger::Check, _) => (false, false),
            (Trigger::Pull, Direction::Push)
            | (Trigger::Push, Direction::Pull)
            | (Trigger::Scheduled, Direction::Manual) => return Err(Error::Direction),
            (Trigger::Pull, _) | (_, Direction::Pull) => (true, false),
            (Trigger::Push, _) | (_, Direction::Push) => (false, true),
            (Trigger::Scheduled, Direction::Bidirectional) => (true, true),
        };
        Ok(Attempt {
            source: self,
            trigger,
            pull,
            push,
            access: None,
        })
    }
    fn finish(&mut self, now: Duration, result: Result<(), Error>) {
        self.retry_after = Duration::ZERO;
        let mut delay = Duration::from_secs(self.settings.interval_seconds.get());
        self.status = match result {
            Ok(()) => {
                self.last_success = Some(now);
                Status::Ready
            }
            Err(Error::Access) => Status::AccessLost,
            Err(error @ (Error::Transient(_) | Error::Unavailable)) => {
                let count = match self.status {
                    Status::Backoff { failures } => failures + 1,
                    _ => 1,
                };
                // Five bounded retries, then resume ordinary polling. A
                // server retry hint is a lower bound even after reconnecting.
                let failures = if count > 5 { 0 } else { count };
                if failures != 0 {
                    let cap = (1000u64 << (failures - 1)).min(60000);
                    let jitter = u64::from(getrandom::u32().unwrap_or(u32::MAX));
                    delay =
                        Duration::from_millis(cap / 2 + jitter * (cap / 2) / u64::from(u32::MAX));
                }
                if let Error::Transient(Some(lower)) = error {
                    self.retry_after = now.saturating_add(lower);
                }
                Status::Backoff { failures }
            }
            Err(_) => Status::Blocked,
        };
        self.next = (self.settings.direction != Direction::Manual
            && matches!(self.status, Status::Ready | Status::Backoff { .. }))
        .then(|| now.saturating_add(delay).max(self.retry_after));
    }
}

/// A successful access check alone cannot release a queued publication.
pub struct Attempt<'a> {
    source: &'a mut Source,
    trigger: Trigger,
    pull: bool,
    push: bool,
    access: Option<Access>,
}
impl Attempt<'_> {
    /// After the caller has reconciled the latest authorized heads and
    /// checked current Token scope and expiry. No rights survive finish().
    pub fn reconciled(&mut self, access: Access) {
        self.access = Some(access);
    }
    fn selected(&self, resource: &Value) -> bool {
        let config = &self.source.settings;
        self.access
            .as_ref()
            .and_then(|a| a.scope.as_ref())
            .is_some_and(|s| s.matches(resource))
            && config.include.matches(resource)
            && !config.exclude.iter().any(|s| s.matches(resource))
    }
    pub fn can_import(&self, resource: &Value) -> bool {
        self.pull && self.selected(resource)
    }
    pub fn can_publish(&self, before: Option<&Value>, after: &Value, origin: Origin) -> bool {
        self.push
            && self.access.as_ref().is_some_and(|a| a.writable)
            && (origin == Origin::LocalEdit
                || (self.trigger == Trigger::Push && origin == Origin::ReviewedRepublication))
            && (before.is_some()
                || !matches!(
                    after["operation"].as_str(),
                    Some("update" | "restore" | "delete")
                ))
            && before.is_none_or(|old| {
                old.get("resourceId") == after.get("resourceId") && self.selected(old)
            })
            && self.selected(after)
    }
    pub fn finish(self, now: Duration, result: Result<(), Error>) {
        self.source.finish(now, result);
    }
}

/// Only a resolution from the already active Ingress generation can be used.
/// A direct decision here must come from that policy, never from proxy failure.
pub struct IngressPlan {
    pub generation: u64,
    pub route: Route,
    /// Provider IDs along the resolved route, including any source bindings
    /// they must fetch synchronously. A repeated provider is recursive.
    pub dependencies: Vec<String>,
}

#[derive(Default)]
pub struct Network {
    /// Populated by the host's system proxy resolver for this HTTPS origin.
    pub system: Option<ProxyEndpoint>,
    /// None on Egress and on hosts with no active Ingress generation.
    pub active_generation: Option<u64>,
    pub ingress: Option<IngressPlan>,
    /// Locally captured sockets and host aliases from current listener state.
    pub listeners: Vec<SocketAddr>,
    pub aliases: BTreeSet<String>,
}

fn same_host(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

impl Network {
    fn captured(&self, url: &Url) -> bool {
        let port = url.port_or_known_default();
        self.listeners.iter().any(|addr| {
            if port != Some(addr.port()) {
                return false;
            }
            let local = addr.ip().to_canonical();
            match url.host() {
                Some(Host::Domain(host)) => {
                    let local_name = same_host(host, "localhost")
                        || self.aliases.iter().any(|name| same_host(name, host));
                    local_name
                        || host
                            .parse::<std::net::IpAddr>()
                            .is_ok_and(|ip| local.is_unspecified() || ip.to_canonical() == local)
                }
                Some(Host::Ipv4(ip)) => local.is_unspecified() || local == ip,
                Some(Host::Ipv6(ip)) => local.is_unspecified() || local == ip.to_canonical(),
                None => true,
            }
        })
    }

    fn resolve<'a>(&'a self, source: &'a Source) -> Result<Option<&'a ProxyEndpoint>, Error> {
        let settings = &source.settings;
        let route = match &settings.route {
            Route::Ingress => {
                let plan = self.ingress.as_ref().ok_or(Error::Unavailable)?;
                if self.active_generation != Some(plan.generation) {
                    return Err(Error::Unavailable);
                }
                let mut seen = BTreeSet::new();
                seen.insert(settings.namespace_id.as_str());
                if plan.dependencies.iter().any(|id| !seen.insert(id.as_str())) {
                    return Err(Error::Loop);
                }
                &plan.route
            }
            other => other,
        };
        let proxy = match route {
            Route::Direct => None,
            Route::Proxy(proxy) => Some(proxy),
            Route::System => Some(self.system.as_ref().ok_or(Error::Unavailable)?),
            Route::Ingress => return Err(Error::Loop),
        };
        if self.captured(&source.origin)
            || proxy.is_some_and(|proxy| {
                self.captured(&proxy.0)
                    || (proxy.0.port_or_known_default() == source.origin.port_or_known_default()
                        && same_host(
                            proxy.0.host_str().unwrap_or_default(),
                            source.origin.host_str().unwrap_or_default(),
                        ))
            })
        {
            return Err(Error::Loop);
        }
        Ok(proxy)
    }
}

/// A local secret must be bound to the selected proxy. A changed system
/// proxy cannot cause credentials to be forwarded to a different host.
pub struct ProxyAuth<'a> {
    pub endpoint: &'a ProxyEndpoint,
    pub user: &'a str,
    pub password: &'a str,
}

#[derive(Clone, Copy)]
pub enum Read {
    Epoch,
    Genesis,
    Access,
    Revocations,
    TrustEvidence,
    Checkpoints,
    Manifest,
    Changes,
    Candidate,
}

/// The validator is opaque and applies only to the requested view. In
/// particular a candidate validator is required for conditional publication.
pub struct Document {
    pub body: Value,
    pub etag: Option<String>,
}

pub struct Transport<'a> {
    client: Client,
    source: &'a Source,
    pull: bool,
    push: bool,
}
impl Attempt<'_> {
    /// Resolve exactly one path before accepting any server credentials.
    /// Disable ambient proxy discovery, redirects and implicit retries.
    pub fn transport(
        &self,
        network: &Network,
        credentials: Option<ProxyAuth<'_>>,
    ) -> Result<Transport<'_>, Error> {
        let proxy = network.resolve(self.source)?;
        let mut builder = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(redirect::Policy::none())
            .retry(retry::never())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30));
        if let Some(endpoint) = proxy {
            let mut configured = Proxy::all(endpoint.0.clone()).map_err(|_| Error::Endpoint)?;
            if let Some(auth) = credentials {
                if auth.endpoint != endpoint {
                    return Err(Error::Access);
                }
                configured = configured.basic_auth(auth.user, auth.password);
            }
            builder = builder.proxy(configured);
        } else if credentials.is_some() {
            return Err(Error::Access);
        }
        Ok(Transport {
            client: builder.build().map_err(|_| Error::Unavailable)?,
            source: self.source,
            pull: self.pull,
            push: self.push,
        })
    }
}

impl Transport<'_> {
    pub async fn access(&self, token: &str) -> Result<Access, Error> {
        Access::from_api(&self.read(token, Read::Access, None).await?.body)
    }

    /// Bounded HTTPS polling against fixed v1 paths. Never send a resource
    /// selector to the public trust and revocation directories. The caller
    /// must also enforce exclusions and current grants on each returned item.
    pub async fn read(
        &self,
        token: &str,
        view: Read,
        cursor: Option<&str>,
    ) -> Result<Document, Error> {
        let transition;
        let mut cursor = cursor;
        let path = match view {
            Read::Epoch => {
                let id = cursor
                    .take()
                    .filter(|s| {
                        s.len() == 36 && s.bytes().all(|v| v.is_ascii_hexdigit() || v == b'-')
                    })
                    .ok_or(Error::Response)?;
                transition = format!("epochs/{id}");
                &transition
            }
            Read::Genesis => "genesis",
            Read::Access => "access",
            Read::Revocations => "revocations",
            Read::TrustEvidence => "trust-evidence",
            Read::Checkpoints => "checkpoints",
            Read::Manifest => "manifest",
            Read::Changes if self.pull => "changes",
            Read::Candidate if self.push => "publications/candidate",
            _ => return Err(Error::Direction),
        };
        if !(43..=128).contains(&token.len())
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(Error::Access);
        }
        let config = &self.source.settings;
        let mut url = self.source.origin.clone();
        url.set_path(&format!(
            "/api/v1/namespaces/{}/{path}",
            config.namespace_id
        ));
        if let Some(cursor) = cursor {
            if matches!(view, Read::Access | Read::Manifest | Read::Candidate)
                || cursor.is_empty()
                || cursor.len() > 2048
                || !cursor
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._~-".contains(&b))
            {
                return Err(Error::Response);
            }
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        if matches!(view, Read::Changes | Read::Manifest) && config.include != Selector::default() {
            let filter = serde_json::to_string(&config.include).map_err(|_| Error::Direction)?;
            if filter.len() > 16384 {
                return Err(Error::Direction);
            }
            url.query_pairs_mut().append_pair("filter", &filter);
        }
        let Document { body: value, etag } =
            Self::response(self.client.get(url).bearer_auth(token)).await?;
        let bound = match view {
            Read::Epoch => value["candidate"]["namespaceId"] == config.namespace_id,
            Read::Genesis => value["receipt"]["namespaceId"] == config.namespace_id,
            Read::Access => true,
            Read::Candidate => {
                value["candidate"]["namespaceId"] == config.namespace_id && etag.is_some()
            }
            _ => value["namespaceId"] == config.namespace_id,
        };
        if !bound {
            return Err(Error::Response);
        }
        Ok(Document { body: value, etag })
    }
}

impl Transport<'_> {
    async fn response(request: reqwest::RequestBuilder) -> Result<Document, Error> {
        let mut response = request
            .header(header::CACHE_CONTROL, "no-store")
            .send()
            .await
            .map_err(|_| Error::Transient(None))?;
        match response.status() {
            StatusCode::OK | StatusCode::CREATED => (),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN | StatusCode::NOT_FOUND => {
                return Err(Error::Access);
            }
            StatusCode::CONFLICT | StatusCode::PRECONDITION_FAILED => return Err(Error::Conflict),
            StatusCode::INSUFFICIENT_STORAGE => return Err(Error::Rejected),
            code if code.is_server_error() || code == StatusCode::TOO_MANY_REQUESTS => {
                let delay = response
                    .headers()
                    .get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse().ok())
                    .map(Duration::from_secs);
                return Err(Error::Transient(delay));
            }
            _ => return Err(Error::Rejected),
        }
        let etag = response
            .headers()
            .get(header::ETAG)
            .map(|v| v.to_str().map(str::to_owned).map_err(|_| Error::Response))
            .transpose()?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Transient(None))? {
            if bytes.len() + chunk.len() > 2 * 1024 * 1024 + 8192 {
                return Err(Error::Response);
            }
            bytes.extend_from_slice(&chunk);
        }
        let value = parse_strict(std::str::from_utf8(&bytes).map_err(|_| Error::Response)?)
            .map_err(|_| Error::Response)?;
        if !value.is_object() {
            return Err(Error::Response);
        }

        Ok(Document { body: value, etag })
    }

    pub(crate) async fn submit(
        &self,
        token: Option<&str>,
        endpoint: &str,
        payload: &Value,
        id: &str,
        tag: Option<&str>,
    ) -> Result<Document, Error> {
        let ns = &self.source.settings.namespace_id;
        let mut url = self.source.origin.clone();
        match endpoint {
            "redeem" if token.is_none() && payload["namespaceId"] == *ns => {
                url.set_path("/api/v1/invitations/redeem")
            }
            "invitations" if token.is_some() => {
                url.set_path(&format!("/api/v1/namespaces/{ns}/invitations"))
            }
            "publications"
                if token.is_some() && tag.is_some() && payload["commit"]["namespaceId"] == *ns =>
            {
                url.set_path(&format!("/api/v1/namespaces/{ns}/publications"))
            }
            "commits" if self.push && token.is_some() && payload["namespaceId"] == *ns => {
                url.set_path(&format!("/api/v1/namespaces/{ns}/commits"))
            }
            _ => return Err(Error::Direction),
        }
        let body =
            pathchord_sync_protocol::jcs::canonicalize(payload).map_err(|_| Error::Rejected)?;
        if body.len() > 1024 * 1024 {
            return Err(Error::Rejected);
        }
        let mut request = self
            .client
            .post(url)
            .header(header::CONTENT_TYPE, "application/json")
            .header("Idempotency-Key", id)
            .body(body);
        if let Some(value) = token {
            request = request.bearer_auth(value)
        }
        if let Some(value) = tag {
            request = request.header(header::IF_MATCH, value)
        }
        Self::response(request).await
    }
    pub(crate) async fn receipt(
        &self,
        token: &str,
        lookup: &crate::outbox::Lookup,
    ) -> Result<Document, Error> {
        if lookup.namespace_id != self.source.settings.namespace_id {
            return Err(Error::Endpoint);
        }
        let url = self
            .source
            .origin
            .join(&lookup.path())
            .map_err(|_| Error::Endpoint)?;
        if url.origin() != self.source.origin.origin() {
            return Err(Error::Endpoint);
        }
        Self::response(self.client.get(url).bearer_auth(token)).await
    }
}
