//! Portable resource projection. Inputs are individual validated declarations,
//! never a serialized runtime snapshot. Validate the combined role graph again
//! after resolving private bindings and before activating a staged declaration.
use pathchord_config::{
    Role,
    sync_fields::{self, Class, Field, MinimumVersion},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use url::Url;

#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Sensitive {
    Subscription,
    ProxyCredentials,
    Headers,
    Transport,
    AuthenticationIdentities,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Strategy {
    #[default]
    Reference,
    Skip,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Declaration,
    SubscriptionCache,
    Runtime,
}

/// Deliberately contain no resource names, paths, URLs or field values.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Error)]
pub enum Withheld {
    #[error("resource is local to this device")]
    Local,
    #[error("unknown or unsupported schema field or variant")]
    Unsupported,
    #[error("sensitive sharing is disabled for this source")]
    Denied,
    #[error("sensitive content cannot be separated safely")]
    Unsafe,
    #[error("invalid configuration envelope")]
    Invalid,
    #[error("private binding required before activation")]
    MissingBinding,
    #[error("local approval required for changed credential use")]
    Reconfirm,
    #[error("private storage unavailable")]
    Storage,
}

type Result<T> = std::result::Result<T, Withheld>;
pub type Credential = BTreeMap<String, String>;

/// Use the role's private credential provider. A staged write must allocate
/// a fresh opaque slot and leave the active binding untouched on any failure.
pub trait PrivateStore {
    fn resolve(&self, reference: &str) -> Option<Credential>;
    fn stage(&mut self, fields: Credential) -> Option<String>;
}

pub struct Disclosure<'a> {
    pub server: &'a str,
    pub namespace: &'a str,
    pub class: Sensitive,
    pub warning: &'static str,
}
impl Disclosure<'_> {
    pub const WARNING: &'static str = "The Sync Server and authorized readers can read these values, including retained history. Signatures do not encrypt them.";
}

/// A new binding, including a change of server for the same Namespace, starts
/// without consent. Never populate this structure from a remote resource.
pub struct Policy {
    role: Role,
    server: String,
    namespace: String,
    shared: BTreeSet<Sensitive>,
    pub strategy: Strategy,
}

/// The only serialized value is the Commit content, which can intentionally
/// contain opted-in secrets. Never use it as a diagnostic or conflict summary.
pub struct Projection {
    content: Value,
    source: (String, String, Role),
    references: bool,
    disclosure: BTreeSet<Sensitive>,
    pub minimum: MinimumVersion,
}

impl Projection {
    /// Recheck the destination and disclosure grant immediately before
    /// handing content to a transport, including previously queued work.
    pub fn content(&self, policy: &Policy) -> Result<&Value> {
        if self.source.0 != policy.server
            || self.source.1 != policy.namespace
            || self.source.2 != policy.role
            || (self.references && policy.strategy == Strategy::Skip)
            || !self.disclosure.is_subset(&policy.shared)
        {
            return Err(Withheld::Denied);
        }
        Ok(&self.content)
    }
}

/// A holding area, not a live declaration. No public accessor bypasses the
/// local confirmation and private-store steps.
pub struct Staged {
    document: Value,
    incoming: Option<Credential>,
    changed: bool,
}

const SUB: &str = "Subscription";
const PROXY: &str = "TransitProxy";
const PROXY_REF: &str = "spec.credentialsRef";
const SUB_REF: &str = "spec.source.credentialsRef";
fn binding(kind: &str) -> Option<&'static str> {
    match kind {
        SUB => Some(SUB_REF),
        PROXY => Some(PROXY_REF),
        _ => None,
    }
}
fn sensitive(kind: &str, path: &str) -> Result<Sensitive> {
    if kind == SUB {
        return Ok(Sensitive::Subscription);
    }
    Ok(match path {
        PROXY_REF | "spec.options.tls.clientKeyField" | "spec.options.tls.reality.shortId" => {
            Sensitive::ProxyCredentials
        }
        "spec.options.headers"
        | "spec.options.transport.headers"
        | "spec.options.transport.httpRequest.headerValues" => Sensitive::Headers,
        "spec.options.transport.path"
        | "spec.options.transport.serviceName"
        | "spec.options.transport.httpRequest.paths" => Sensitive::Transport,
        "spec.match.authenticationIdentities" => Sensitive::AuthenticationIdentities,
        _ => return Err(Withheld::Unsupported),
    })
}

fn value<'a>(doc: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(doc, |v, key| v.get(key))
}
fn replace(doc: &mut Value, path: &str, field: Option<Value>) -> Result<()> {
    let mut ptr = doc;
    let mut parts = path.split('.').peekable();
    while let Some(part) = parts.next() {
        let object = ptr.as_object_mut().ok_or(Withheld::MissingBinding)?;
        if parts.peek().is_none() {
            if let Some(v) = field {
                object.insert(part.into(), v);
            } else {
                object.remove(part);
            }
            return Ok(());
        }
        if field.is_none() && !object.contains_key(part) {
            return Ok(());
        }
        ptr = object.entry(part).or_insert_with(|| json!({}));
    }
    Err(Withheld::Unsupported)
}

fn present(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Object(o) => !o.is_empty(),
        Value::Array(a) => !a.is_empty(),
        _ => true,
    }
}

fn contains_key_material(v: &str) -> bool {
    (v.contains("-----BEGIN ") && v.contains("PRIVATE KEY"))
        || v.as_bytes()
            .starts_with(pathchord_config::IDENTITY_FILE_HEADER)
}
fn public_text(v: &str) -> Result<()> {
    // Arbitrary maps and URL-like values are not a credential escape hatch.
    if contains_key_material(v)
        || v.contains("://")
            && Url::parse(v).map_or(true, |u| {
                !u.username().is_empty()
                    || u.password().is_some()
                    || u.query().is_some()
                    || u.fragment().is_some()
                    || !matches!(u.path(), "" | "/" | "/dns-query")
            })
    {
        return Err(Withheld::Unsafe);
    }
    Ok(())
}
fn private_name(key: &str) -> bool {
    let name = key.to_ascii_lowercase().replace(['-', '_', '.'], "");
    [
        "privatekey",
        "synctoken",
        "syncservertoken",
        "managementcredential",
        "admintoken",
        "roottoken",
        "managementtoken",
        "password",
        "authorization",
        "secret",
        "bearertoken",
        "apikey",
        "webtoken",
    ]
    .iter()
    .any(|v| name.contains(v))
}

struct Inventory<'a> {
    kind: &'a str,
    role: Role,
    fields: Vec<&'static Field>,
    minimum: MinimumVersion,
}
impl<'a> Inventory<'a> {
    fn inspect(role: Role, doc: &'a Value) -> Result<Self> {
        let kind = doc["kind"].as_str().ok_or(Withheld::Invalid)?;
        if doc["apiVersion"] != "pathchord.io/v1"
            || !doc["metadata"]["name"].is_string()
            || !doc["spec"].is_object()
        {
            return Err(Withheld::Invalid);
        }
        let mut found = Self {
            kind,
            role,
            fields: vec![],
            minimum: [0; 3],
        };
        found.object("", doc)?;
        if kind == SUB {
            validate_subscription(&doc["spec"])?;
        }
        if kind == PROXY {
            let spec = &doc["spec"];
            let protocol = spec["protocol"].as_str().ok_or(Withheld::Invalid)?;
            if protocol != "direct"
                && (spec["host"]
                    .as_str()
                    .is_none_or(|s| s.is_empty() || s.contains(['@', '/', '?', '#']))
                    || !matches!(spec["port"].as_u64(), Some(1..=65535)))
            {
                return Err(Withheld::Invalid);
            }
        }
        Ok(found)
    }
    fn object(&mut self, parent: &str, v: &Value) -> Result<()> {
        for (name, x) in v.as_object().ok_or(Withheld::Invalid)? {
            if name.is_empty() || name.contains('.') {
                return Err(Withheld::Unsupported);
            }
            let path = if parent.is_empty() {
                name.clone()
            } else {
                format!("{parent}.{name}")
            };
            let field =
                sync_fields::lookup(self.role, self.kind, &path).ok_or(Withheld::Unsupported)?;
            self.fields.push(field);
            if field.class == Class::Secret {
                return Err(Withheld::Local);
            }
            if field.class != Class::Local {
                self.minimum = self.minimum.max(field.minimum);
            }
            self.shape(field, field.shape.split('=').next().unwrap_or_default(), x)?;
        }
        Ok(())
    }
    fn shape(&mut self, field: &Field, shape: &str, x: &Value) -> Result<()> {
        let has = |name| shape.split('|').any(|s| s == name);
        match x {
            Value::Null if has("null") => Ok(()),
            Value::Bool(_) if has("boolean") => Ok(()),
            Value::Number(n) if has("integer") && n.is_u64() => {
                if !field.features.is_empty() {
                    self.minimum = self.minimum.max(
                        field
                            .feature_minimum(&n.to_string())
                            .ok_or(Withheld::Unsupported)?,
                    );
                }
                Ok(())
            }
            Value::String(s) if has("string") => {
                if contains_key_material(s) {
                    return Err(Withheld::Unsafe);
                }
                if field.class == Class::Portable {
                    public_text(s)?;
                    if field.path.ends_with(".host") && s.contains(['@', '?', '#', '/']) {
                        return Err(Withheld::Unsafe);
                    }
                }
                if !field.features.is_empty() {
                    self.minimum = self
                        .minimum
                        .max(field.feature_minimum(s).ok_or(Withheld::Unsupported)?);
                }
                if let Some(floor) = field.network_minimum(s) {
                    self.minimum = self.minimum.max(floor);
                }
                Ok(())
            }
            Value::Array(items) if shape.starts_with('[') => {
                let item = shape
                    .strip_prefix('[')
                    .and_then(|s| s.split_once(']'))
                    .ok_or(Withheld::Unsupported)?
                    .0;
                for v in items {
                    self.shape(field, item, v)?;
                }
                Ok(())
            }
            Value::Object(entries) if shape.starts_with('{') => {
                let item = shape
                    .strip_prefix('{')
                    .and_then(|s| s.strip_suffix('}'))
                    .ok_or(Withheld::Unsupported)?;
                for (key, v) in entries {
                    let header =
                        field.path.ends_with("headers") || field.path.ends_with("headerValues");
                    if private_name(key)
                        && (!header || key.to_ascii_lowercase().contains("pathchord"))
                    {
                        return Err(Withheld::Unsafe);
                    }
                    if field.class == Class::Portable {
                        public_text(key)?;
                    }
                    self.minimum = self
                        .minimum
                        .max(field.map_key_minimum(key).ok_or(Withheld::Unsupported)?);
                    self.shape(field, item, v)?;
                }
                Ok(())
            }
            Value::Object(_) if has("object") || has("open-object") => self.object(field.path, x),
            _ => Err(Withheld::Unsupported),
        }
    }
}

fn validate_subscription(spec: &Value) -> Result<()> {
    let source = &spec["source"];
    let raw = source["url"].as_str().ok_or(Withheld::Invalid)?;
    let url = Url::parse(raw).map_err(|_| Withheld::Unsafe)?;
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || raw.chars().any(char::is_control)
        || !source["type"].is_string()
    {
        return Err(Withheld::Unsafe);
    }
    if let Some(agent) = source["userAgent"].as_str()
        && (agent.trim().is_empty()
            || agent.len() > 1024
            || !agent.bytes().all(|b| (32..=126).contains(&b)))
    {
        return Err(Withheld::Invalid);
    }
    for (group, field, range) in [
        ("refresh", "intervalSeconds", 60..=604800),
        ("refresh", "timeoutSeconds", 1..=300),
        ("refresh", "maxAttempts", 1..=10),
        ("refresh", "backoffSeconds", 1..=3600),
        ("cache", "maxAgeSeconds", 60..=2592000),
    ] {
        if spec[group][field]
            .as_u64()
            .is_some_and(|n| !range.contains(&n))
        {
            return Err(Withheld::Invalid);
        }
    }
    Ok(())
}

pub(crate) fn valid_slot(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Complete engine documents, arbitrary file fields and private keys cannot
/// safely be split into portable data. Reject the entire record.
fn check_credential(kind: &str, credential: &Credential) -> Result<()> {
    let approved = |name: &str| {
        if kind == SUB {
            return name == "bearer_token";
        }
        matches!(
            name,
            "username"
                | "password"
                | "uuid"
                | "flow"
                | "security"
                | "cipher"
                | "alter_id"
                | "auth"
                | "obfs"
                | "obfs_password"
                | "psk"
                | "userkey"
                | "version"
                | "host_key"
                | "http_path"
                | "trojan_go_ss_method"
                | "trojan_go_ss_password"
                | "up_mbps"
                | "down_mbps"
                | "server_ports"
                | "hop_interval"
                | "congestion_control"
                | "udp_relay_mode"
                | "heartbeat"
                | "zero_rtt_handshake"
                | "udp_over_stream"
                | "plugin"
                | "plugin_opts"
                | "gecko_min_packet_size"
                | "gecko_max_packet_size"
                | "up_bytes_per_second"
                | "down_bytes_per_second"
                | "hop_interval_max"
        )
    };
    if credential.is_empty()
        || credential.len() > 32
        || credential.iter().any(|(k, v)| {
            !approved(k)
                || v.len() > 4096
                || contains_key_material(v)
                || (kind == SUB && (v.is_empty() || v.chars().any(char::is_control)))
        })
        || serde_json::to_vec(credential)
            .map_err(|_| Withheld::Unsafe)?
            .len()
            > 65536
    {
        return Err(Withheld::Unsafe);
    }
    Ok(())
}

impl Policy {
    pub fn new(role: Role, source: &crate::source::Source) -> Self {
        Self {
            role,
            server: source.settings().origin.clone(),
            namespace: source.settings().namespace_id.clone(),
            shared: BTreeSet::new(),
            strategy: Strategy::Reference,
        }
    }
    pub fn enable(
        &mut self,
        class: Sensitive,
        confirm: impl FnOnce(Disclosure<'_>) -> bool,
    ) -> bool {
        self.shared.contains(&class)
            || confirm(Disclosure {
                server: &self.server,
                namespace: &self.namespace,
                class,
                warning: Disclosure::WARNING,
            }) && self.shared.insert(class)
    }
    pub fn disable(&mut self, class: Sensitive) {
        self.shared.remove(&class);
    }
    fn gate(&self, doc: &Value) -> Result<()> {
        let kind = doc["kind"].as_str().ok_or(Withheld::Unsupported)?;
        if kind == SUB && !self.shared.contains(&Sensitive::Subscription) {
            return Err(Withheld::Denied);
        }
        let envelope = sync_fields::lookup(self.role, kind, "kind").ok_or(Withheld::Unsupported)?;
        if matches!(envelope.class, Class::Local | Class::Secret) {
            return Err(Withheld::Local);
        }
        Ok(())
    }

    /// Apply the same gate before allocating a UUID or constructing deletion
    /// metadata. Skipped declarations never generate inferred tombstones.
    pub fn project(
        &self,
        origin: Origin,
        doc: &Value,
        store: &impl PrivateStore,
    ) -> Result<Projection> {
        if origin != Origin::Declaration {
            return Err(Withheld::Local);
        }
        self.gate(doc)?;
        let inventory = Inventory::inspect(self.role, doc)?;
        let kind = inventory.kind;
        let mut resource = doc.clone();
        if resource["metadata"].get("namespace").is_none() {
            resource["metadata"]["namespace"] = json!("default");
        }
        let mut disclosure = BTreeSet::new();
        if kind == SUB {
            disclosure.insert(Sensitive::Subscription);
        }
        let mut requirements = BTreeSet::new();
        let mut credentials = None;
        for f in inventory.fields {
            match f.class {
                Class::Local => {
                    // Never weaken an authorization predicate or replace
                    // custom trust roots with implicit system trust.
                    if let Some(v) = value(doc, f.path)
                        && (matches!(
                            f.path,
                            "spec.match.processExecutables"
                                | "spec.options.tls.certificates"
                                | "spec.options.tls.clientCertificates"
                        ) && present(v)
                            || f.path == "spec.options.tls.truststore" && *v != json!(["system"]))
                    {
                        return Err(Withheld::Unsafe);
                    }
                    replace(&mut resource, f.path, None)?;
                }
                Class::Secret => return Err(Withheld::Local),
                Class::Portable => (),
                Class::Sensitive if kind == SUB && f.path != SUB_REF => (),
                Class::Sensitive => {
                    let field = value(doc, f.path).ok_or(Withheld::Unsupported)?;
                    if !present(field) {
                        replace(&mut resource, f.path, None)?;
                        continue;
                    }
                    let class = sensitive(kind, f.path)?;
                    if !self.shared.contains(&class) {
                        if self.strategy == Strategy::Skip {
                            return Err(Withheld::Denied);
                        }
                        requirements.insert(f.path);
                        replace(&mut resource, f.path, None)?;
                        continue;
                    }
                    disclosure.insert(class);
                    if Some(f.path) == binding(kind) {
                        let slot = field
                            .as_str()
                            .filter(|s| valid_slot(s))
                            .ok_or(Withheld::Unsafe)?;
                        let fields = store.resolve(slot).ok_or(Withheld::MissingBinding)?;
                        check_credential(kind, &fields)?;
                        credentials = Some(fields);
                        replace(&mut resource, f.path, None)?;
                    } else if f.path == "spec.options.tls.clientKeyField" {
                        return Err(Withheld::Unsafe);
                    }
                }
            }
        }
        let mut content = json!({"resource":resource});
        if !requirements.is_empty() {
            content["requires"] = json!(requirements);
        }
        if let Some(incoming) = credentials {
            content["credentials"] = json!(incoming);
        }
        Ok(Projection {
            content,
            source: (self.server.clone(), self.namespace.clone(), self.role),
            references: !requirements.is_empty(),
            disclosure,
            minimum: inventory.minimum,
        })
    }

    /// Build only the kind, selector metadata and null payload for a locally
    /// confirmed deletion. A withheld resource produces no marker.
    pub fn tombstone(
        &self,
        origin: Origin,
        prior: &Value,
        store: &impl PrivateStore,
    ) -> Result<Projection> {
        let mut projection = self.project(origin, prior, store)?;
        let doc = &projection.content["resource"];
        let mut metadata = doc["metadata"].clone();
        metadata
            .as_object_mut()
            .ok_or(Withheld::Invalid)?
            .remove("annotations");
        projection.content =
            json!({"kind":doc["kind"],"metadata":metadata,"operation":"delete","content":null});
        Ok(projection)
    }

    /// The caller supplies the previous declaration approved for this same
    /// stable resource, never a same-name match from another owner. Existing
    /// private slots remain in place for omitted authentication values.
    pub fn receive(
        &self,
        content: &Value,
        approved: Option<&Value>,
        store: &impl PrivateStore,
    ) -> Result<Staged> {
        let doc = &content["resource"];
        self.gate(doc)?;
        if content.as_object().is_none_or(|o| {
            o.keys()
                .any(|k| !matches!(k.as_str(), "resource" | "requires" | "credentials"))
        }) {
            return Err(Withheld::Unsupported);
        }
        let inventory = Inventory::inspect(self.role, doc)?;
        let kind = inventory.kind;
        for f in inventory.fields {
            match f.class {
                Class::Local | Class::Secret => return Err(Withheld::Local),
                Class::Portable => (),
                Class::Sensitive => {
                    if Some(f.path) == binding(kind) || f.path == "spec.options.tls.clientKeyField"
                    {
                        return Err(Withheld::Unsafe);
                    }
                    if !self.shared.contains(&sensitive(kind, f.path)?) {
                        return Err(Withheld::Denied);
                    }
                }
            }
        }
        let mut incoming: Option<Credential> = content
            .get("credentials")
            .map(|fields| {
                let path = binding(kind).ok_or(Withheld::Unsafe)?;
                if !self.shared.contains(&sensitive(kind, path)?) {
                    return Err(Withheld::Denied);
                }
                let credential =
                    serde_json::from_value(fields.clone()).map_err(|_| Withheld::Unsafe)?;
                check_credential(kind, &credential)?;
                Ok(credential)
            })
            .transpose()?;
        let mut document = doc.clone();
        let mut reuse = false;
        if let Some(active) = approved {
            let local = Inventory::inspect(self.role, active)?;
            if local.kind != kind {
                return Err(Withheld::Unsafe);
            }
            for f in local.fields {
                if f.class != Class::Local
                    && (f.class != Class::Sensitive || kind == SUB && f.path != SUB_REF)
                {
                    continue;
                }
                let old = value(active, f.path).ok_or(Withheld::Unsupported)?;
                if !present(old) && f.path != "spec.options.tls.truststore" {
                    continue;
                }
                if f.class == Class::Sensitive {
                    reuse = true;
                }
                if Some(f.path) == binding(kind) {
                    let slot = old
                        .as_str()
                        .filter(|s| valid_slot(s))
                        .ok_or(Withheld::Unsafe)?;
                    let previous = store.resolve(slot);
                    if incoming.is_some() && previous != incoming {
                        continue;
                    }
                    // Identical data should not generate a new private file or
                    // repeatedly prompt for a change to an opaque slot name.
                    previous.ok_or(Withheld::MissingBinding)?;
                    incoming = None;
                }
                if value(doc, f.path).is_none_or(|v| !present(v)) {
                    replace(&mut document, f.path, Some(old.clone()))?;
                }
            }
            // The entire subscription URL may carry a token, even without
            // a separate credentialsRef. Never silently redirect its use.
            reuse |= kind == SUB && active["spec"]["source"]["url"] != doc["spec"]["source"]["url"];
        }
        if let Some(required) = content.get("requires") {
            if kind == SUB || self.strategy == Strategy::Skip {
                return Err(Withheld::Denied);
            }
            let items = required
                .as_array()
                .filter(|a| !a.is_empty())
                .ok_or(Withheld::Invalid)?;
            let mut seen = BTreeSet::new();
            for item in items {
                let path = item.as_str().ok_or(Withheld::Invalid)?;
                if !seen.insert(path)
                    || value(doc, path).is_some()
                    || !matches!(sync_fields::lookup(self.role,kind,path),Some(f) if f.class==Class::Sensitive)
                    || Some(path) == binding(kind) && content.get("credentials").is_some()
                {
                    return Err(Withheld::Unsafe);
                }
                if !value(&document, path).is_some_and(present) {
                    return Err(Withheld::MissingBinding);
                }
            }
        }
        if kind == SUB
            && document["spec"]["cache"].is_object()
            && document["spec"]["cache"].get("path").is_none()
        {
            let mut bytes = [0u8; 16];
            getrandom::fill(&mut bytes).map_err(|_| Withheld::Storage)?;
            let id = u128::from_le_bytes(bytes);
            document["spec"]["cache"]["path"] = json!(format!("sync-{id:032x}.snapshot"));
        }
        let changed = reuse && approved.is_some_and(|local| scope(local) != scope(&document));
        Ok(Staged {
            document,
            incoming,
            changed,
        })
    }
}

fn scope(document: &Value) -> Value {
    let spec = &document["spec"];
    match document["kind"].as_str() {
        Some(SUB) => spec["source"].clone(),
        Some(PROXY) => json!({"host":spec["host"],"port":spec["port"],"protocol":spec["protocol"],
            "credentialsRef":spec["credentialsRef"],"options":spec["options"]}),
        _ => spec.clone(),
    }
}

impl Staged {
    pub fn needs_confirmation(&self) -> bool {
        self.changed
    }
    /// Only a trusted local UI may grant reuse. No remote signature or
    /// serialized field can set this approval. Stage values before the host's
    /// existing graph transaction and collect unused slots if that fails.
    pub fn materialize(
        mut self,
        store: &mut impl PrivateStore,
        confirm: impl FnOnce() -> bool,
    ) -> Result<Value> {
        if self.changed && !confirm() {
            return Err(Withheld::Reconfirm);
        }
        if let Some(credential) = self.incoming {
            let slot = store
                .stage(credential)
                .filter(|s| valid_slot(s))
                .ok_or(Withheld::Storage)?;
            let path = binding(self.document["kind"].as_str().ok_or(Withheld::Invalid)?)
                .ok_or(Withheld::Invalid)?;
            replace(&mut self.document, path, Some(Value::String(slot)))?;
        }
        Ok(self.document)
    }
}

/// A raw proposal has no authority to authorize private bindings or local
/// fields. Anything requiring those must go through Policy::receive.
pub(crate) fn plain_update(role: Role, content: &Value) -> bool {
    content.as_object().is_some_and(|o| o.len() == 1)
        && Inventory::inspect(role, &content["resource"]).is_ok_and(|inventory| {
            inventory.kind != SUB
                && inventory
                    .fields
                    .iter()
                    .all(|field| field.class == Class::Portable)
        })
}
