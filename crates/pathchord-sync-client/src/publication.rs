//! One-way publication of validated user YAML and explicit workspace edits.
//! Watcher state contains digests only. The host keeps its discovery lock
//! until the corresponding local queue transaction has committed.
use crate::{
    ownership::{Carrier, Catalog, Change, Definition, Key},
    projection::{Disclosure, Origin, Policy, PrivateStore, Sensitive, Strategy, Withheld},
    selection::requirement,
    source::{Direction, Settings, Source},
};
use pathchord_config::Role;
use pathchord_policy::{Generation, KubeConfig, resource_objects};
use pathchord_sync_protocol::{
    jcs::canonicalize,
    merkle::{MAX_CHANGES, commit_statement},
    trust::Digest,
};
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("local queue did not accept the change")]
    Outbox(#[from] crate::outbox::Error),
    #[error("publication database unavailable")]
    Storage,
    #[error("the combined configuration is invalid")]
    Invalid,
    #[error("ownership or content changed after review")]
    Stale,
    #[error("explicit Commit required")]
    Manual,
    #[error("file removal requires a separate deletion decision")]
    ConfirmDeletion,
    #[error("no local change to publish")]
    Unchanged,
    #[error("destination is not eligible or requires manual selection")]
    Destination,
    #[error("source ownership unavailable")]
    Ownership(#[from] crate::ownership::Error),
    #[error("resource withheld")]
    Withheld(#[from] Withheld),
}
type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Default, Clone, Copy)]
pub struct Automation {
    pub commit_user_yaml: bool,
    pub push_after_commit: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Clean,
    Edited,
    Removed,
    /// Lost user carrier or sync ownership without a known export baseline.
    Review,
    Localized,
}

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct Fingerprint {
    file: Digest,
    resource: Digest,
}
struct Document {
    resource: Value,
    fingerprint: Fingerprint,
}
fn hash(doc: &Value) -> Result<Digest> {
    Ok(Sha256::digest(canonicalize(doc).map_err(|_| Error::Invalid)?).into())
}

fn documents(role: Role, files: &[String]) -> Result<BTreeMap<Key, Document>> {
    let inputs = files.iter().map(String::as_str);
    match role {
        Role::Ingress => {
            KubeConfig::from_documents(inputs)
                .and_then(|c| c.into_validated_snapshot(Generation::new(1)))
                .map_err(|_| Error::Invalid)?;
        }
        Role::Egress => {
            pathchord_config::parse_egress_service_documents(inputs).map_err(|_| Error::Invalid)?;
        }
    }
    let mut seen = BTreeMap::new();
    for text in files {
        let file = Sha256::digest(text.as_bytes()).into();
        for raw in resource_objects(text).map_err(|_| Error::Invalid)? {
            let resource = serde_json::to_value(raw).map_err(|_| Error::Invalid)?;
            let key = Key::from_resource(&resource)?;
            let fingerprint = Fingerprint {
                file,
                resource: hash(&resource)?,
            };
            if seen
                .insert(
                    key,
                    Document {
                        resource,
                        fingerprint,
                    },
                )
                .is_some()
            {
                return Err(Error::Invalid);
            }
        }
    }
    Ok(seen)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Marker {
    carrier: Carrier,
    // A watch notification may cover several objects in the same user file.
    // File digests detect generated writes. Resource digests isolate semantic edits.
    clean: Option<Fingerprint>,
    observed: Option<Fingerprint>,
    previous: Option<Digest>,
}

pub fn initialize(db: &Connection) -> Result<()> {
    Catalog::initialize(db)?;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_yaml(
      namespace TEXT NOT NULL,kind TEXT NOT NULL,name TEXT NOT NULL,marker BLOB NOT NULL,
      PRIMARY KEY(namespace,kind,name))",
    )?;
    Ok(())
}
impl Marker {
    fn load(db: &Connection, key: &Key) -> Result<Option<Self>> {
        let data: Option<Vec<u8>> = db
            .query_row(
                "SELECT marker FROM sync_yaml WHERE namespace=? AND kind=? AND name=?",
                params![key.namespace, key.kind, key.name],
                |r| r.get(0),
            )
            .optional()?;
        data.map(|v| serde_json::from_slice(&v).map_err(|_| Error::Storage))
            .transpose()
    }
    fn save(&self, tx: &Transaction<'_>, key: &Key) -> Result<()> {
        let data = serde_json::to_vec(self).map_err(|_| Error::Storage)?;
        tx.execute("INSERT INTO sync_yaml VALUES(?,?,?,?) ON CONFLICT(namespace,kind,name) DO UPDATE SET marker=excluded.marker",
            params![key.namespace,key.kind,key.name,data])?;
        Ok(())
    }
}

/// Called by the trusted workspace renderer in the generation transaction.
/// Never infer ownership or signing authority from the file path or bytes.
pub fn record_export(tx: &Transaction<'_>, key: &Key, generated: &str) -> Result<()> {
    let catalog = Catalog::load(tx)?;
    let entry = catalog.entry(key).ok_or(Error::Stale)?;
    if entry.carrier != Carrier::Synced || entry.dirty {
        return Err(Error::Stale);
    }
    let docs: Vec<Value> = resource_objects(generated)
        .map_err(|_| Error::Invalid)?
        .into_iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<_, _>>()
        .map_err(|_| Error::Invalid)?;
    if docs.len() != 1 || Key::from_resource(&docs[0])? != *key {
        return Err(Error::Invalid);
    }
    let fingerprint = Fingerprint {
        file: Sha256::digest(generated.as_bytes()).into(),
        resource: hash(&docs[0])?,
    };
    Marker {
        carrier: Carrier::Synced,
        clean: Some(fingerprint),
        observed: Some(fingerprint),
        previous: Some(fingerprint.resource),
    }
    .save(tx, key)
}

struct Observation {
    marker: Marker,
    state: State,
    owner: Digest,
    links: Digest,
}

// Bind review to exact source identities and parent versions, including a
// private binding change that has no effect on the portable payload digest.
fn links(catalog: &Catalog, key: &Key) -> Result<Digest> {
    let entry = catalog.entry(key).ok_or(Error::Stale)?;
    let mut values = Vec::new();
    for pair in catalog.sources(key) {
        let link = catalog.association(pair).ok_or(Error::Stale)?;
        values.push(json!([
            pair,
            link.version,
            link.evidence,
            link.base.as_ref().map(Definition::digest)
        ]));
    }
    hash(&json!([
        entry.definition.binding(),
        entry.dirty,
        entry.preferred,
        values
    ]))
}

pub struct Scan {
    role: Role,
    entries: BTreeMap<Key, Observation>,
}

impl Scan {
    /// The input is the entire live graph, including managed documents.
    /// No partial scan, invalid graph or parse error can synthesize a deletion.
    pub fn observe(tx: &Transaction<'_>, role: Role, files: &[String]) -> Result<Self> {
        let current = documents(role, files)?;
        let catalog = Catalog::load(tx)?;
        let mut entries = BTreeMap::new();
        for (key, entry) in catalog.declarations() {
            let previous = Marker::load(tx, key)?.filter(|m| m.carrier == entry.carrier);
            let observed = current.get(key).map(|d| d.fingerprint);
            let clean = previous.as_ref().and_then(|m| m.clean);
            let prior = previous.as_ref().and_then(|m| m.previous);
            let marker = Marker {
                carrier: entry.carrier,
                clean,
                observed,
                previous: observed.map(|d| d.resource).or(prior),
            };
            let state = match (entry.carrier, observed) {
                (Carrier::Localized, _) => State::Localized,
                (Carrier::MissingUser, _) => State::Review,
                (Carrier::Synced, _) if clean.is_none() => State::Review,
                (_, None) if prior.is_some() => State::Removed,
                (_, None) => State::Review,
                (_, Some(actual))
                    if !entry.dirty
                        && clean.is_some_and(|base| {
                            base.file == actual.file || base.resource == actual.resource
                        }) =>
                {
                    State::Clean
                }
                _ => State::Edited,
            };
            if previous.as_ref() != Some(&marker) {
                marker.save(tx, key)?;
            }
            entries.insert(
                key.clone(),
                Observation {
                    marker,
                    state,
                    owner: entry.definition.digest(),
                    links: links(&catalog, key)?,
                },
            );
        }
        Ok(Self { role, entries })
    }
    pub fn state(&self, key: &Key) -> Option<State> {
        self.entries.get(key).map(|o| o.state)
    }
    /// Check only the affected atomic group, after the host has stored the
    /// fetched remote state. Permanent denials have no YAML dependency.
    pub fn blocked<'a>(&self, members: impl IntoIterator<Item = &'a Key>) -> bool {
        members.into_iter().any(|k| {
            self.entries
                .get(k)
                .is_some_and(|o| o.marker.carrier != Carrier::Synced || o.state != State::Clean)
        })
    }
}

pub enum Release<'a> {
    Automatic,
    Commit,
    /// The explicit deletion preview retains the last known local document.
    /// Never generate a tombstone from absence or a missing selector result.
    ConfirmDelete(&'a Value),
}
pub struct Item<'a> {
    pub key: &'a Key,
    pub release: Release<'a>,
    /// Immediate unpublished ancestor from this destination's durable outbox.
    pub parent: Option<&'a str>,
}

pub struct Draft {
    pub commit: Value,
    /// Permission to schedule a push. The transport still rechecks source
    /// access, current versions, projection consent, link and delivery holds.
    pub schedule_push: bool,
}

pub struct Publisher {
    role: Role,
    settings: Settings,
    policy: Policy,
    pub automation: Automation,
}
impl Publisher {
    pub fn new(role: Role, source: &Source) -> Self {
        Self {
            role,
            settings: source.settings().clone(),
            policy: Policy::new(role, source),
            automation: Automation::default(),
        }
    }
    pub fn enable(
        &mut self,
        class: Sensitive,
        confirm: impl FnOnce(Disclosure<'_>) -> bool,
    ) -> bool {
        self.policy.enable(class, confirm)
    }
    pub fn disable(&mut self, class: Sensitive) {
        self.policy.disable(class)
    }
    pub fn strategy(&mut self, strategy: Strategy) {
        self.policy.strategy = strategy;
    }
    fn selected(&self, resource: &Value) -> bool {
        self.settings.include.matches(resource)
            && !self.settings.exclude.iter().any(|s| s.matches(resource))
    }
}

pub struct Group<'a> {
    pub scan: &'a Scan,
    pub live: &'a [String],
    pub epoch: &'a str,
    pub items: &'a [Item<'a>],
}

fn random() -> Result<[u8; 16]> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error::Storage)?;
    Ok(bytes)
}
fn uuid() -> Result<String> {
    let mut bytes = random()?;
    bytes[6] = bytes[6] & 15 | 64;
    bytes[8] = bytes[8] & 63 | 128;
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
fn valid_uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}

impl Publisher {
    /// Capture one immutable unsigned Commit and insert it into the caller's
    /// local outbox atomically with the reviewed markers. Reopen any cached
    /// outbox handle afterwards. No signing or network work happens here.
    pub fn commit(
        &self,
        db: &mut Connection,
        group: Group<'_>,
        private: &impl PrivateStore,
    ) -> Result<Draft> {
        let Group {
            scan,
            live,
            epoch,
            items,
        } = group;
        if self.role != scan.role
            || !valid_uuid(epoch)
            || items.is_empty()
            || items.len() > MAX_CHANGES
        {
            return Err(Error::Invalid);
        }
        if self.settings.direction == Direction::Pull {
            return Err(Error::Destination);
        }
        let docs = documents(self.role, live)?;
        let tx = db.transaction()?;
        let namespace = &self.settings.namespace_id;
        let mut seen = BTreeSet::new();
        let mut local_commits = Vec::new();
        let mut changes = Vec::new();
        let mut catalog = Catalog::load(&tx)?;
        let group_id = uuid()?;
        for item in items {
            let key = item.key;
            if !seen.insert(key) {
                return Err(Error::Invalid);
            }
            let review = scan.entries.get(key).ok_or(Error::Stale)?;
            let observed = docs.get(key);
            if review.marker.observed != observed.map(|d| d.fingerprint)
                || Marker::load(&tx, key)?.as_ref() != Some(&review.marker)
            {
                return Err(Error::Stale);
            }
            let entry = catalog.entry(key).ok_or(Error::Stale)?;
            if review.owner != entry.definition.digest()
                || review.marker.carrier != entry.carrier
                || review.links != links(&catalog, key)?
            {
                return Err(Error::Stale);
            }
            let automatic = matches!(item.release, Release::Automatic);
            if automatic {
                if entry.carrier != Carrier::User
                    || entry.adopted
                    || !self.automation.commit_user_yaml
                    || self.settings.direction == Direction::Manual
                {
                    return Err(Error::Manual);
                }
                if catalog.sources(key).any(|p| p.namespace_id != *namespace) {
                    return Err(Error::Destination);
                }
            }
            let (projection, deleting) = match (review.state, &item.release) {
                (State::Removed, Release::ConfirmDelete(previous)) => {
                    if Some(hash(previous)?) != review.marker.previous {
                        return Err(Error::Stale);
                    }
                    (
                        self.policy
                            .tombstone(Origin::Declaration, previous, private)?,
                        true,
                    )
                }
                (State::Removed, _) => return Err(Error::ConfirmDeletion),
                // A matching local declaration can be explicitly reviewed for a
                // new destination. Never forward an exported workspace copy.
                (State::Clean, Release::Commit)
                    if entry.carrier == Carrier::User
                        && !catalog.sources(key).any(|p| p.namespace_id == *namespace) =>
                {
                    let doc = &observed.ok_or(Error::Stale)?.resource;
                    (
                        self.policy.project(Origin::Declaration, doc, private)?,
                        false,
                    )
                }
                (State::Clean, _) => return Err(Error::Unchanged),
                (State::Edited, Release::Commit | Release::Automatic) => {
                    let doc = &observed.ok_or(Error::Stale)?.resource;
                    (
                        self.policy.project(Origin::Declaration, doc, private)?,
                        false,
                    )
                }
                _ => return Err(Error::Stale),
            };
            let content = projection.content(&self.policy)?;
            let resource = if deleting {
                content
            } else {
                &content["resource"]
            };
            if !self.selected(resource) {
                return Err(Error::Destination);
            }
            if entry.dirty {
                if !deleting
                    && Definition::projected(content, entry.definition.binding())?.digest()
                        != review.owner
                {
                    return Err(Error::Stale);
                }
                local_commits.push(Change::Commit {
                    key: key.clone(),
                    expected: review.owner,
                });
            }
            if !catalog.sources(key).any(|p| p.namespace_id == *namespace) {
                if entry.carrier != Carrier::User || deleting {
                    return Err(Error::Destination);
                }
                catalog = Catalog::apply_in(
                    &tx,
                    &[Change::Allocate {
                        namespace_id: namespace.clone(),
                        key: key.clone(),
                    }],
                    &Default::default(),
                    |_| true,
                )?;
            }
            let pair = catalog
                .sources(key)
                .find(|p| p.namespace_id == *namespace)
                .ok_or(Error::Destination)?;
            let association = catalog.association(pair).ok_or(Error::Stale)?;
            if association
                .version
                .as_ref()
                .is_some_and(|v| v.epoch != epoch)
            {
                return Err(Error::Stale);
            }
            if let Some(prior) = &association.base {
                if !self.selected(prior.resource()) {
                    return Err(Error::Destination);
                }
                if automatic && !deleting && prior.digest() == hash(content)? {
                    return Err(Error::Unchanged);
                }
            }
            let base = if let Some(parent) = item.parent {
                if !valid_uuid(parent) {
                    return Err(Error::Invalid);
                }
                json!({"commitId":parent})
            } else if let Some(v) = &association.version {
                json!({"revision":v.revision})
            } else {
                Value::Null
            };
            let operation = if deleting {
                if base.is_null() {
                    return Err(Error::Stale);
                }
                "delete"
            } else if base.is_null() {
                "create"
            } else {
                "update"
            };
            let mut metadata = resource["metadata"].clone();
            metadata
                .as_object_mut()
                .ok_or(Error::Invalid)?
                .remove("annotations");
            metadata["compatibility"] = json!({(self.role.name()):requirement(projection.minimum,None).map_err(|_|Error::Invalid)?});
            let data = if deleting { &Value::Null } else { content };
            changes.push(json!({
                "resourceId":pair.resource_id,"groupId":group_id,"operation":operation,"base":base,
                "kind":key.kind,"metadata":metadata,"content":data,
                "digest":hash(data)?.iter().map(|b|format!("{b:02x}")).collect::<String>(),
                "nonce":format!("{:032x}",u128::from_be_bytes(random()?)),
            }));
        }
        let commit = json!({"namespaceId":namespace,"epoch":epoch,"commitId":uuid()?,"changes":changes,"signatures":[]});
        if commit_statement(&commit).is_none()
            || canonicalize(&commit).map_err(|_| Error::Invalid)?.len() > 1024 * 1024
        {
            return Err(Error::Invalid);
        }
        let draft = Draft {
            commit,
            schedule_push: self.automation.push_after_commit
                && self.settings.direction != Direction::Manual,
        };
        if !local_commits.is_empty() {
            Catalog::apply_in(&tx, &local_commits, &Default::default(), |_| true)?;
        }
        crate::outbox::enqueue_in(&tx, draft.commit.clone())?;
        for (key, review) in &scan.entries {
            if seen.contains(key) {
                let mut acknowledged = review.marker.clone();
                acknowledged.clean = acknowledged.observed;
                acknowledged.previous = acknowledged.observed.map(|m| m.resource);
                acknowledged.save(&tx, key)?;
            }
        }
        tx.commit()?;
        Ok(draft)
    }
}
