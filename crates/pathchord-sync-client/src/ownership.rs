//! Ownership is independent of signing, publishing and traffic authorization.
//! Reconcile one complete authorized group in a local SQLite transaction,
//! after source selection and private binding checks. No activation or file
//! write happens here. The caller validates the proposed combined graph.
use std::collections::{BTreeMap, BTreeSet};

use pathchord_sync_protocol::{jcs::canonicalize, offline::Version, trust::Digest};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid portable declaration or identity")]
    Invalid,
    #[error("ownership storage unavailable or inconsistent")]
    Store,
    #[error("revision, Epoch or ownership snapshot changed")]
    Stale,
    #[error("explicitly unlinked association")]
    Unlinked,
    #[error("manual ownership or conflict decision required")]
    Conflict,
    #[error("user declaration missing, choose transfer or unlink")]
    MissingCarrier,
    #[error("explicit confirmation required")]
    Review,
    #[error("deletion barrier requires a forward restore")]
    Deleted,
    #[error("shared base unavailable")]
    MissingBase,
    #[error("source detached or awaiting an independent grant decision")]
    Detached,
    #[error("combined graph or authorization check failed")]
    Validation,
}
type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Store
    }
}

fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == b'-',
            _ => c.is_ascii_digit() || matches!(c, b'a'..=b'f'),
        })
}
fn allocate_uuid() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error::Store)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let s = format!("{:032x}", u128::from_be_bytes(bytes));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Pair {
    pub namespace_id: String,
    pub resource_id: String,
}
impl Pair {
    fn valid(&self) -> bool {
        uuid(&self.namespace_id) && uuid(&self.resource_id)
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Key {
    pub namespace: String,
    pub kind: String,
    pub name: String,
}
impl Key {
    pub fn from_resource(resource: &Value) -> Result<Self> {
        let meta = &resource["metadata"];
        let field = |v: &Value| {
            v.as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or(Error::Invalid)
        };
        Ok(Self {
            namespace: meta
                .get("namespace")
                .map(field)
                .transpose()?
                .unwrap_or_else(|| "default".into()),
            kind: field(&resource["kind"])?,
            name: field(&meta["name"])?,
        })
    }
}

/// A projected role declaration. Never log the document or duplicate inline
/// credential material in the ownership database. The private store supplies
/// a local binding identity whenever credential requirements are present.
#[derive(Clone, Serialize, Deserialize)]
pub struct Definition {
    resource: Value,
    portable: Digest,
    binding: Option<Digest>,
}
impl Definition {
    pub fn projected(content: &Value, binding: Option<Digest>) -> Result<Self> {
        if (content.get("requires").is_some() || content.get("credentials").is_some())
            && binding.is_none()
        {
            return Err(Error::Conflict);
        }
        let mut normalized = content.clone();
        let resource = normalized.get_mut("resource").ok_or(Error::Invalid)?;
        let key = Key::from_resource(resource)?;
        if resource["apiVersion"] != "pathchord.io/v1" || !resource["spec"].is_object() {
            return Err(Error::Invalid);
        }
        resource["metadata"]["namespace"] = Value::String(key.namespace);
        let bytes = canonicalize(&normalized).map_err(|_| Error::Invalid)?;
        Ok(Self {
            resource: normalized["resource"].take(),
            portable: Sha256::digest(bytes).into(),
            binding,
        })
    }
    pub fn resource(&self) -> &Value {
        &self.resource
    }
    pub fn key(&self) -> Result<Key> {
        Key::from_resource(&self.resource)
    }
    pub fn digest(&self) -> Digest {
        self.portable
    }
    pub fn binding(&self) -> Option<Digest> {
        self.binding
    }
    fn identical(&self, other: &Self) -> bool {
        self.portable == other.portable && self.binding == other.binding
    }
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Carrier {
    User,
    MissingUser,
    Synced,
    Localized,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Entry {
    pub carrier: Carrier,
    pub definition: Definition,
    pub preferred: Option<Pair>,
    pub dirty: bool,
    #[serde(default)]
    pub pending_delete: bool,
    #[serde(default)]
    pub adopted: bool,
}

#[derive(Clone, Copy, Serialize, Deserialize, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    Deleted,
    Unlinked,
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Association {
    pub key: Key,
    pub status: Status,
    pub version: Option<Version>,
    pub base: Option<Definition>,
    pub evidence: Option<Digest>,
}

/// Inputs are verified locally, including explicit approval for unsigned
/// data. An evidence digest can never be inferred from a wire signature.
#[derive(Clone)]
pub struct Incoming {
    pub pair: Pair,
    pub version: Version,
    pub verified: Option<Digest>,
}
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Choice {
    #[default]
    Automatic,
    SelectOnce,
    Remember,
}

#[derive(Default)]
pub struct Policy {
    pub accept_signed_deletions: BTreeSet<String>,
}

pub enum Change {
    User(Definition),
    UserRemoved(Key),
    Transfer(Key),
    UnlinkMissing(Key),
    Localize(Key),
    Detach(DetachRequest),
    /// A new source binding never clears earlier per-resource exclusions.
    Reattach(String),
    /// After explicit local deletion confirmation. Never a remote tombstone.
    DeleteLocal(Key),
    StageDeletion(Key),
    /// Restoring a historical revision stages a new edit. Only restoring the
    /// exact formal base can discard an edit without creating a draft.
    RestoreReviewed {
        incoming: Incoming,
        definition: Definition,
    },
    AdoptLocalized(Key),
    /// The outbox captures this exact locally validated draft in the same
    /// transaction. Its recorded base and publication evidence do not advance.
    Commit {
        key: Key,
        expected: Digest,
    },
    Edit {
        key: Key,
        definition: Definition,
    },
    Allocate {
        namespace_id: String,
        key: Key,
    },
    Move {
        from: Key,
        to: Definition,
        confirmed: bool,
    },
    Apply {
        incoming: Incoming,
        definition: Definition,
        choice: Choice,
        restore: bool,
    },
    Delete {
        incoming: Incoming,
        key: Key,
        confirmed: bool,
    },
    /// Local consent covers this exact pair and candidate. The caller
    /// rechecks authority, differences, permissions and graph dependencies.
    Link {
        incoming: Incoming,
        definition: Definition,
    },
    /// Only after independent confirmation of a recovered baseline.
    SwitchEpoch {
        namespace_id: String,
        previous: String,
        next: String,
    },
}

#[derive(Default)]
pub struct Catalog {
    entries: BTreeMap<Key, Entry>,
    links: BTreeMap<Pair, Association>,
    epochs: BTreeMap<String, String>,
    detached: BTreeMap<String, DetachRecord>,
}

impl Catalog {
    pub fn initialize(db: &Connection) -> Result<()> {
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_ownership')",
            [],
            |row| row.get(0),
        )?;
        if exists {
            let tx = db.unchecked_transaction()?;
            let upgraded:bool=tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('sync_ownership') WHERE name='detached')",
                [],
                |r|r.get(0),
            )?;
            if !upgraded {
                tx.execute_batch(
                    "ALTER TABLE sync_ownership ADD COLUMN detached BLOB NOT NULL DEFAULT X'7b7d'",
                )?;
            }
            Self::load(&tx)?;
            tx.commit()?;
            return Ok(());
        }
        let tx = db.unchecked_transaction()?;
        tx.execute_batch(
            "CREATE TABLE sync_ownership(
            singleton INTEGER PRIMARY KEY CHECK(singleton=1),
            entries BLOB NOT NULL, links BLOB NOT NULL, epochs BLOB NOT NULL, detached BLOB NOT NULL);
            INSERT INTO sync_ownership VALUES(1,X'5b5d',X'5b5d',X'7b7d',X'7b7d');",
        )?;
        tx.commit()?;
        Ok(())
    }
    pub fn load(db: &Connection) -> Result<Self> {
        let [entries, links, epochs, detached]: [Vec<u8>; 4] = db.query_row(
            "SELECT entries,links,epochs,detached FROM sync_ownership WHERE singleton=1",
            [],
            |r| Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?]),
        )?;
        let entries: Vec<(Key, Entry)> = serde_json::from_slice(&entries)?;
        let links: Vec<(Pair, Association)> = serde_json::from_slice(&links)?;
        let count = (entries.len(), links.len());
        let catalog = Self {
            entries: entries.into_iter().collect(),
            links: links.into_iter().collect(),
            epochs: serde_json::from_slice(&epochs)?,
            detached: serde_json::from_slice(&detached)?,
        };
        if count != (catalog.entries.len(), catalog.links.len())
            || catalog
                .detached
                .iter()
                .any(|(ns, receipt)| !uuid(ns) || receipt.decision.expected.namespace_id != *ns)
            || catalog
                .entries
                .iter()
                .any(|(key, entry)| entry.definition.key().as_ref() != Ok(key))
            || catalog.links.iter().any(|(pair, link)| {
                !pair.valid()
                    || link.status == Status::Active
                        && (!catalog.entries.contains_key(&link.key)
                            || catalog.detached.contains_key(&pair.namespace_id))
            })
        {
            return Err(Error::Store);
        }
        Ok(catalog)
    }
    /// Salvage conveys only an exclusion, never the earlier Epoch, evidence,
    /// activation, private binding or a working association.
    pub(crate) fn copy_exclusion(tx: &Transaction<'_>, old: &Pair, new: &Pair) -> Result<()> {
        let mut catalog = Self::load(tx)?;
        if !old.valid()
            || !new.valid()
            || old.namespace_id == new.namespace_id
            || catalog.links.contains_key(new)
        {
            return Err(Error::Conflict);
        }
        let prior = catalog.association(old).ok_or(Error::Invalid)?;
        if prior.status == Status::Unlinked {
            let marker = Association {
                key: prior.key.clone(),
                status: Status::Unlinked,
                version: None,
                base: None,
                evidence: None,
            };
            catalog.links.insert(new.clone(), marker);
            tx.execute(
                "UPDATE sync_ownership SET links=? WHERE singleton=1",
                params![serde_json::to_vec(
                    &catalog.links.iter().collect::<Vec<_>>()
                )?],
            )?;
        }
        Ok(())
    }
    pub fn entry(&self, key: &Key) -> Option<&Entry> {
        self.entries.get(key)
    }
    pub fn association(&self, pair: &Pair) -> Option<&Association> {
        self.links.get(pair)
    }
    pub fn is_unlinked(&self, pair: &Pair) -> bool {
        self.association(pair)
            .is_some_and(|link| link.status == Status::Unlinked)
    }
    pub fn sources<'a>(&'a self, key: &'a Key) -> impl Iterator<Item = &'a Pair> {
        self.links
            .iter()
            .filter(move |(_, a)| a.key == *key && a.status == Status::Active)
            .map(|(id, _)| id)
    }
    pub fn declarations(&self) -> impl Iterator<Item = (&Key, &Entry)> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.carrier != Carrier::MissingUser)
    }
    pub fn materialized(&self) -> impl Iterator<Item = (&Key, &Entry)> {
        self.declarations()
            .filter(|(_, e)| e.carrier != Carrier::User && !e.pending_delete)
    }

    /// Caller owns the outer transaction so a queue hold or publication
    /// journal can be persisted atomically with the affected associations.
    pub fn apply_in(
        tx: &Transaction<'_>,
        changes: &[Change],
        policy: &Policy,
        validate: impl FnOnce(&Self) -> bool,
    ) -> Result<Self> {
        let mut next = Self::load(tx)?;
        let mut user_keys = BTreeSet::new();
        let mut incoming_pairs = BTreeSet::new();
        for change in changes {
            if let Change::User(doc) = change
                && !user_keys.insert(doc.key()?)
            {
                return Err(Error::Conflict);
            }
            if let Change::Apply { incoming, .. }
            | Change::Link { incoming, .. }
            | Change::Delete { incoming, .. } = change
                && !incoming_pairs.insert(&incoming.pair)
            {
                return Err(Error::Conflict);
            }
            next.apply(change, policy)?;
        }
        if !validate(&next) {
            return Err(Error::Validation);
        }
        let entries = serde_json::to_vec(&next.entries.iter().collect::<Vec<_>>())?;
        let links = serde_json::to_vec(&next.links.iter().collect::<Vec<_>>())?;
        let epochs = serde_json::to_vec(&next.epochs)?;
        if tx.execute(
            "UPDATE sync_ownership SET entries=?,links=?,epochs=?,detached=? WHERE singleton=1",
            params![entries, links, epochs, serde_json::to_vec(&next.detached)?],
        )? != 1
        {
            return Err(Error::Store);
        }
        Ok(next)
    }

    pub fn reconcile(
        db: &mut Connection,
        changes: &[Change],
        policy: &Policy,
        validate: impl FnOnce(&Self) -> bool,
    ) -> Result<Self> {
        let tx = db.transaction()?;
        let next = Self::apply_in(&tx, changes, policy, validate)?;
        if changes.iter().any(|op| {
            matches!(
                op,
                Change::Detach(_) | Change::Localize(_) | Change::UnlinkMissing(_)
            )
        }) {
            crate::outbox::hold_unlinked(&tx, &next).map_err(|_| Error::Store)?;
        }
        tx.commit()?;
        Ok(next)
    }

    pub(crate) fn pinned_epoch(&self, ns: &str) -> Option<&str> {
        self.epochs.get(ns).map(String::as_str)
    }

    fn check_version(&self, incoming: &Incoming) -> Result<()> {
        let Incoming { pair, version, .. } = incoming;
        if self.detached.contains_key(&pair.namespace_id) {
            return Err(Error::Detached);
        }
        if !pair.valid()
            || !uuid(&version.epoch)
            || pair.namespace_id != version.namespace_id
            || !(1..1_u64 << 53).contains(&version.revision)
        {
            return Err(Error::Invalid);
        }
        if self
            .epochs
            .get(&pair.namespace_id)
            .is_some_and(|epoch| epoch != &version.epoch)
        {
            return Err(Error::Stale);
        }
        if self
            .links
            .get(pair)
            .and_then(|link| link.version.as_ref())
            .is_some_and(|last| last.epoch == version.epoch && last.revision > version.revision)
        {
            return Err(Error::Stale);
        }
        Ok(())
    }

    fn attach(&mut self, incoming: &Incoming, key: Key, status: Status, base: Option<Definition>) {
        let Incoming {
            pair,
            version,
            verified,
        } = incoming;
        self.epochs
            .insert(pair.namespace_id.clone(), version.epoch.clone());
        self.links.insert(
            pair.clone(),
            Association {
                key,
                status,
                version: Some(version.clone()),
                base,
                evidence: *verified,
            },
        );
    }

    fn unlink(&mut self, key: &Key, missing: bool) -> Result<()> {
        let entry = self.entries.get_mut(key).ok_or(Error::Invalid)?;
        if missing {
            if entry.carrier != Carrier::MissingUser {
                return Err(Error::Conflict);
            }
            self.entries.remove(key);
        } else {
            if entry.carrier != Carrier::Synced || entry.dirty {
                return Err(Error::Conflict);
            }
            entry.carrier = Carrier::Localized;
            entry.preferred = None;
        }
        for link in self
            .links
            .values_mut()
            .filter(|link| link.key == *key && link.status == Status::Active)
        {
            link.status = Status::Unlinked;
        }
        Ok(())
    }
    fn apply(&mut self, change: &Change, policy: &Policy) -> Result<()> {
        match change {
            Change::User(definition) => {
                let key = definition.key()?;
                if self
                    .entry(&key)
                    .is_some_and(|e| !matches!(e.carrier, Carrier::User | Carrier::MissingUser))
                {
                    return Err(Error::Conflict);
                }
                let preferred = self.entry(&key).and_then(|entry| entry.preferred.clone());
                let adopted = self.entry(&key).is_some_and(|e| e.adopted);
                self.entries.insert(
                    key,
                    Entry {
                        carrier: Carrier::User,
                        definition: definition.clone(),
                        preferred,
                        dirty: false,
                        pending_delete: false,
                        adopted,
                    },
                );
            }
            Change::UserRemoved(key) => {
                if self.entry(key).is_none_or(|e| e.carrier != Carrier::User) {
                    return Err(Error::Conflict);
                }
                if self.sources(key).next().is_some() {
                    self.entries.get_mut(key).ok_or(Error::Invalid)?.carrier = Carrier::MissingUser;
                } else {
                    self.entries.remove(key);
                }
            }
            Change::Transfer(key) => {
                let entry = self.entries.get_mut(key).ok_or(Error::Invalid)?;
                if entry.carrier != Carrier::MissingUser
                    || !self.links.values().any(|a| {
                        a.status == Status::Active
                            && a.key == *key
                            && a.base
                                .as_ref()
                                .is_some_and(|v| v.identical(&entry.definition))
                    })
                {
                    return Err(Error::Conflict);
                }
                entry.carrier = Carrier::Synced;
            }
            Change::UnlinkMissing(key) => self.unlink(key, true)?,
            Change::Localize(key) => self.unlink(key, false)?,
            Change::RestoreReviewed {
                incoming,
                definition,
            } => {
                let key = definition.key()?;
                let link = self.association(&incoming.pair).ok_or(Error::Invalid)?;
                let current = link.version.as_ref().ok_or(Error::Stale)?;
                let historical = incoming.version.revision < current.revision;
                if link.status != Status::Active
                    || link.key != key
                    || incoming.version.namespace_id != current.namespace_id
                    || incoming.version.epoch != current.epoch
                    || incoming.version.revision == 0
                    || incoming.version.revision > current.revision
                    || (!historical
                        && !link
                            .base
                            .as_ref()
                            .is_some_and(|base| base.identical(definition)))
                {
                    return Err(Error::Stale);
                }
                let entry = self.entries.get_mut(&key).ok_or(Error::Invalid)?;
                if entry.carrier != Carrier::Synced
                    || entry.definition.binding() != definition.binding()
                {
                    return Err(Error::Conflict);
                }
                entry.definition = definition.clone();
                entry.pending_delete = false;
                entry.dirty = historical;
            }
            Change::StageDeletion(key) => {
                let entry = self.entries.get_mut(key).ok_or(Error::Invalid)?;
                if entry.carrier != Carrier::Synced || entry.pending_delete {
                    return Err(Error::Conflict);
                }
                // Keep the definition and formal base until explicit commit.
                entry.dirty = true;
                entry.pending_delete = true;
            }
            Change::AdoptLocalized(key) => {
                if self.sources(key).next().is_some() {
                    return Err(Error::Conflict);
                }
                let entry = self.entries.get_mut(key).ok_or(Error::Invalid)?;
                if entry.carrier != Carrier::Localized {
                    return Err(Error::Conflict);
                }
                entry.carrier = Carrier::User;
                entry.adopted = true;
            }
            Change::DeleteLocal(key) => {
                if self
                    .entry(key)
                    .is_none_or(|entry| entry.carrier != Carrier::Localized)
                    || self.sources(key).next().is_some()
                {
                    return Err(Error::Conflict);
                }
                self.entries.remove(key);
            }
            Change::Commit { key, expected } => {
                let entry = self.entries.get_mut(key).ok_or(Error::Invalid)?;
                if entry.carrier != Carrier::Synced || !entry.dirty {
                    return Err(Error::Conflict);
                }
                if entry.definition.digest() != *expected {
                    return Err(Error::Stale);
                }
                entry.dirty = false;
            }
            Change::Detach(request) => self.detach(request)?,
            Change::Reattach(ns) => {
                if !self
                    .detached
                    .get(ns)
                    .is_some_and(|decision| decision.completed)
                {
                    return Err(Error::Detached);
                }
                self.detached.remove(ns);
            }
            Change::Edit { key, definition } => {
                let entry = self.entries.get_mut(key).ok_or(Error::Invalid)?;
                if entry.pending_delete
                    || !matches!(entry.carrier, Carrier::Synced | Carrier::Localized)
                    || (entry.definition.binding.is_some() && definition.binding.is_none())
                    || definition.key()? != *key
                {
                    return Err(Error::Conflict);
                }
                entry.definition = definition.clone();
                entry.dirty = entry.carrier == Carrier::Synced;
            }
            Change::Allocate { namespace_id, key } => {
                if self.detached.contains_key(namespace_id) {
                    return Err(Error::Detached);
                }
                if !uuid(namespace_id)
                    || self.entry(key).is_none_or(|entry| {
                        matches!(entry.carrier, Carrier::MissingUser | Carrier::Localized)
                    })
                {
                    return Err(Error::Conflict);
                }
                if self.sources(key).any(|p| p.namespace_id == *namespace_id) {
                    return Ok(());
                }
                if self.links.iter().any(|(id, a)| {
                    id.namespace_id == *namespace_id
                        && a.key == *key
                        && a.status == Status::Unlinked
                }) {
                    return Err(Error::Unlinked);
                }
                let pair = Pair {
                    namespace_id: namespace_id.clone(),
                    resource_id: allocate_uuid()?,
                };
                self.links.insert(
                    pair,
                    Association {
                        key: key.clone(),
                        status: Status::Active,
                        version: None,
                        base: None,
                        evidence: None,
                    },
                );
            }
            Change::Move {
                from,
                to,
                confirmed,
            } => {
                if !confirmed {
                    return Err(Error::Review);
                }
                let key = to.key()?;
                if key.kind != from.kind || self.entries.contains_key(&key) {
                    return Err(Error::Conflict);
                }
                let mut entry = self.entries.remove(from).ok_or(Error::Invalid)?;
                if !matches!(entry.carrier, Carrier::Synced | Carrier::User)
                    || entry.definition.binding != to.binding
                {
                    return Err(Error::Conflict);
                }
                entry.definition = to.clone();
                entry.dirty = entry.carrier == Carrier::Synced;
                self.entries.insert(key.clone(), entry);
                for link in self
                    .links
                    .values_mut()
                    .filter(|a| a.status == Status::Active && a.key == *from)
                {
                    link.key = key.clone();
                }
            }
            Change::Apply {
                incoming,
                definition,
                choice,
                restore,
            } => self.receive(incoming, definition, *choice, *restore, false)?,
            Change::Link {
                incoming,
                definition,
            } => self.receive(incoming, definition, Choice::SelectOnce, false, true)?,
            Change::Delete {
                incoming,
                key,
                confirmed,
            } => {
                if self.is_unlinked(&incoming.pair) {
                    return Err(Error::Unlinked);
                }
                self.check_version(incoming)?;
                if !confirmed
                    && !(incoming.verified.is_some()
                        && policy
                            .accept_signed_deletions
                            .contains(&incoming.pair.namespace_id))
                {
                    return Err(Error::Review);
                }
                if let Some(link) = self.links.get(&incoming.pair) {
                    if link.key != *key {
                        return Err(Error::Conflict);
                    }
                    if link.version.as_ref() == Some(&incoming.version) {
                        return if link.status == Status::Deleted {
                            Ok(())
                        } else {
                            Err(Error::Stale)
                        };
                    }
                    if link.status == Status::Active {
                        self.release(&incoming.pair, key)?;
                    }
                }
                self.attach(incoming, key.clone(), Status::Deleted, None);
            }
            Change::SwitchEpoch {
                namespace_id,
                previous,
                next,
            } => {
                if self.detached.contains_key(namespace_id) {
                    return Err(Error::Detached);
                }
                if !uuid(next)
                    || next == previous
                    || self.epochs.get(namespace_id) != Some(previous)
                {
                    return Err(Error::Stale);
                }
                self.epochs.insert(namespace_id.clone(), next.clone());
            }
        }
        Ok(())
    }

    fn release(&mut self, pair: &Pair, key: &Key) -> Result<()> {
        let entry = self.entries.get(key).ok_or(Error::Store)?;
        if entry.carrier == Carrier::MissingUser {
            return Err(Error::MissingCarrier);
        }
        if entry.dirty
            || (entry.carrier == Carrier::User
                && self
                    .links
                    .get(pair)
                    .and_then(|a| a.base.as_ref())
                    .is_some_and(|base| !base.identical(&entry.definition)))
        {
            return Err(Error::Conflict);
        }
        let mut others = self
            .links
            .iter()
            .filter(|(p, link)| *p != pair && link.key == *key && link.status == Status::Active)
            .peekable();
        if entry.carrier == Carrier::Synced {
            if others.peek().is_none() {
                self.entries.remove(key);
                return Ok(());
            }
            if !others.any(|(_, link)| {
                link.base
                    .as_ref()
                    .is_some_and(|doc| doc.identical(&entry.definition))
            }) {
                return Err(Error::Conflict);
            }
        }
        if entry.preferred.as_ref() == Some(pair) {
            self.entries.get_mut(key).ok_or(Error::Store)?.preferred = None;
        }
        Ok(())
    }

    fn receive(
        &mut self,
        incoming: &Incoming,
        definition: &Definition,
        choice: Choice,
        restore: bool,
        relink: bool,
    ) -> Result<()> {
        let pair = &incoming.pair;
        if self.is_unlinked(pair) != relink {
            return Err(Error::Unlinked);
        }
        self.check_version(incoming)?;
        let key = definition.key()?;
        let previous = self.links.get(pair);
        if restore != previous.is_some_and(|a| a.status == Status::Deleted) {
            return Err(Error::Deleted);
        }
        let established = previous.is_some_and(|a| a.status == Status::Active && a.key == key);
        if let Some(old) = previous {
            if old.key.kind != key.kind {
                return Err(Error::Conflict);
            }
            if old.version.as_ref() == Some(&incoming.version)
                && !old
                    .base
                    .as_ref()
                    .is_some_and(|base| base.identical(definition))
            {
                return Err(Error::Stale);
            }
            if old.key != key && old.status == Status::Active {
                let prior = self.entries.get(&old.key).ok_or(Error::Store)?;
                if prior.carrier != Carrier::Synced || prior.dirty {
                    return Err(Error::Conflict);
                }
                let old_key = old.key.clone();
                self.release(pair, &old_key)?;
            }
        }
        if self.links.iter().any(|(p, a)| {
            p.namespace_id == pair.namespace_id
                && p != pair
                && a.key == key
                && (a.status == Status::Active || (!established && choice == Choice::Automatic))
        }) {
            return Err(Error::Conflict);
        }
        let only_source = self.sources(&key).all(|p| p == pair);
        if let Some(entry) = self.entries.get_mut(&key) {
            if entry.carrier == Carrier::MissingUser {
                return Err(Error::MissingCarrier);
            }
            if entry.dirty {
                return Err(Error::Conflict);
            }
            if entry.carrier == Carrier::Localized {
                if !relink || !entry.definition.identical(definition) {
                    return Err(Error::Conflict);
                }
                entry.carrier = Carrier::Synced;
            }
            if !entry.definition.identical(definition) {
                if entry.carrier == Carrier::User || entry.definition.binding != definition.binding
                {
                    return Err(Error::Conflict);
                }
                if choice == Choice::Automatic
                    && !only_source
                    && entry.preferred.as_ref() != Some(pair)
                {
                    return Err(Error::Conflict);
                }
                entry.definition = definition.clone();
            }
            if choice == Choice::Remember {
                entry.preferred = Some(pair.clone());
            }
        } else {
            self.entries.insert(
                key.clone(),
                Entry {
                    carrier: Carrier::Synced,
                    definition: definition.clone(),
                    preferred: (choice == Choice::Remember).then(|| pair.clone()),
                    pending_delete: false,
                    adopted: false,
                    dirty: false,
                },
            );
        }
        self.attach(incoming, key, Status::Active, Some(definition.clone()));
        Ok(())
    }
}

impl Catalog {
    /// Compare only edits to the same UUID at the retained common base.
    /// Neither the incoming version nor the new Commit becomes active here.
    pub fn merge(
        &self,
        incoming: &Incoming,
        remote: Option<&Definition>,
        validate: impl FnOnce(&Self) -> bool,
    ) -> Result<UnsignedMerge> {
        if self.is_unlinked(&incoming.pair) {
            return Err(Error::Unlinked);
        }
        self.check_version(incoming)?;
        let link = self.links.get(&incoming.pair).ok_or(Error::MissingBase)?;
        let base = link.base.as_ref().ok_or(Error::MissingBase)?;
        let last = link.version.as_ref().ok_or(Error::MissingBase)?;
        let local = self.entries.get(&link.key).ok_or(Error::Conflict)?;
        let remote = remote.ok_or(Error::Conflict)?;
        if last.epoch != incoming.version.epoch
            || last.revision >= incoming.version.revision
            || self.sources(&link.key).count() != 1
            || local.carrier != Carrier::Synced
            || !local.dirty
            || base.key()? != link.key
            || remote.key()? != link.key
            || !matches!(
                link.key.kind.as_str(),
                "DNSPolicy" | "TrafficPolicy" | "FallbackPolicy"
            )
            || [base, &local.definition, remote]
                .iter()
                .any(|d| d.binding.is_some())
        {
            return Err(Error::Conflict);
        }
        let content = merge(
            &link.key.kind,
            &[],
            Some(&base.resource),
            Some(&local.definition.resource),
            Some(&remote.resource),
        )?
        .ok_or(Error::Conflict)?;
        let definition = Definition::projected(&json!({"resource":content}), None)?;
        let mut preview = Self {
            entries: self.entries.clone(),
            links: self.links.clone(),
            epochs: self.epochs.clone(),
            detached: self.detached.clone(),
        };
        preview
            .entries
            .get_mut(&link.key)
            .ok_or(Error::Store)?
            .definition = definition.clone();
        if !validate(&preview) {
            return Err(Error::Validation);
        }
        Ok(UnsignedMerge {
            commit_id: allocate_uuid()?,
            pair: incoming.pair.clone(),
            base: incoming.version.clone(),
            definition,
        })
    }
}

pub struct UnsignedMerge {
    pub commit_id: String,
    pub pair: Pair,
    pub base: Version,
    pub definition: Definition,
}

// Independent metadata keys and the reviewed policy tuning fields below
// commute. Never infer safe merge semantics just because a value is a map.
fn merge(
    kind: &str,
    path: &[&str],
    base: Option<&Value>,
    local: Option<&Value>,
    remote: Option<&Value>,
) -> Result<Option<Value>> {
    if local == remote {
        return Ok(local.cloned());
    }
    let scalar = match path {
        ["metadata", "annotations" | "labels", _] => true,
        ["spec", "timeoutSeconds" | "maxInflight"]
        | ["spec", "cache", "maxEntries" | "maxTtlSeconds"] => kind == "DNSPolicy",
        ["spec", "scheduler" | "sessionReplicationBudgetBps"] => kind == "TrafficPolicy",
        _ => false,
    };
    if scalar {
        if local == base {
            return Ok(remote.cloned());
        }
        if remote == base {
            return Ok(local.cloned());
        }
        return Err(Error::Conflict);
    }
    let container = matches!(
        path,
        [] | ["metadata"] | ["metadata", "annotations" | "labels"] | ["spec"] | ["spec", "cache"]
    );
    if !container {
        return Err(Error::Conflict);
    }
    // Optional labels and annotations default to an empty map on all
    // three sides. Preserve strict presence checks for policy objects.
    let empty = serde_json::Map::new();
    let [original, a, b] = [base, local, remote].map(|value| match value {
        Some(Value::Object(map)) => Ok(map),
        None if matches!(path, ["metadata", "annotations" | "labels"]) => Ok(&empty),
        _ => Err(Error::Conflict),
    });
    let (original, a, b) = (original?, a?, b?);
    let mut result = serde_json::Map::new();
    for key in original
        .keys()
        .chain(a.keys())
        .chain(b.keys())
        .collect::<BTreeSet<_>>()
    {
        let mut field = path.to_vec();
        field.push(key);
        if let Some(value) = merge(kind, &field, original.get(key), a.get(key), b.get(key))? {
            result.insert(key.clone(), value);
        }
    }
    Ok(Some(Value::Object(result)))
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigurationDisposition {
    /// Keep the sole declaration, localizing only resources without other owners.
    #[default]
    Localize,
    /// Remove only unmodified, exclusively sync-owned declarations.
    RemoveExclusive,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantDisposition {
    #[default]
    RemoveSource,
    /// Requires the role's explicit authorization to retain reviewed grants.
    ConvertToLocal,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Disposition {
    pub configuration: ConfigurationDisposition,
    pub grants: GrantDisposition,
}

/// Supplied by the role's independent grant owner under its generation guard.
/// IDs are local references to exact grant relations, never bearer credentials.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantSnapshot {
    pub namespace_id: String,
    pub generation: u64,
    pub relations: BTreeSet<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GrantDecision {
    pub request_id: String,
    pub expected: GrantSnapshot,
    pub disposition: GrantDisposition,
}
#[derive(Clone, Serialize, Deserialize)]
struct DetachRecord {
    decision: GrantDecision,
    completed: bool,
}

pub struct DetachRequest {
    snapshot: Digest,
    grant: GrantDecision,
    configuration: ConfigurationDisposition,
}

impl DetachRequest {
    pub(crate) fn decision(&self) -> &GrantDecision {
        &self.grant
    }
}

pub struct DetachPreview {
    pub exclusive: BTreeSet<Key>,
    pub shared: BTreeSet<Key>,
    pub user: BTreeSet<Key>,
    request: DetachRequest,
}
impl DetachPreview {
    pub fn grants(&self) -> &GrantDecision {
        &self.request.grant
    }
    pub fn configuration(&self) -> ConfigurationDisposition {
        self.request.configuration
    }
    /// Re-read the grant snapshot after the user confirms the exact plan.
    /// The role serializes this check with the start of the detach transaction.
    pub fn confirm(self, current: &GrantSnapshot) -> Result<Change> {
        if &self.request.grant.expected != current {
            return Err(Error::Stale);
        }
        Ok(Change::Detach(self.request))
    }
}

impl Catalog {
    fn snapshot(&self) -> Result<Digest> {
        let wire = serde_json::to_vec(&(
            self.entries.iter().collect::<Vec<_>>(),
            self.links.iter().collect::<Vec<_>>(),
            &self.epochs,
            &self.detached,
        ))?;
        Ok(Sha256::digest(wire).into())
    }

    pub fn preview_detach(
        &self,
        grants: GrantSnapshot,
        options: Disposition,
    ) -> Result<DetachPreview> {
        let namespace = &grants.namespace_id;
        if !uuid(namespace) || self.detached.contains_key(namespace) {
            return Err(Error::Detached);
        }
        let mut exclusive = BTreeSet::new();
        let mut shared = BTreeSet::new();
        let mut user = BTreeSet::new();
        for (id, link) in &self.links {
            if id.namespace_id != *namespace || link.status != Status::Active {
                continue;
            }
            let entry = self.entry(&link.key).ok_or(Error::Store)?;
            if matches!(entry.carrier, Carrier::User | Carrier::MissingUser) {
                user.insert(link.key.clone());
            } else if self.sources(&link.key).any(|p| p != id) {
                shared.insert(link.key.clone());
            } else {
                exclusive.insert(link.key.clone());
            }
        }
        Ok(DetachPreview {
            exclusive,
            shared,
            user,
            request: DetachRequest {
                snapshot: self.snapshot()?,
                grant: GrantDecision {
                    request_id: allocate_uuid()?,
                    expected: grants,
                    disposition: options.grants,
                },
                configuration: options.configuration,
            },
        })
    }

    fn detach(&mut self, request: &DetachRequest) -> Result<()> {
        if self.snapshot()? != request.snapshot {
            return Err(Error::Stale);
        }
        let namespace = &request.grant.expected.namespace_id;
        let departing = self
            .links
            .iter()
            .filter(|(id, link)| id.namespace_id == *namespace && link.status == Status::Active)
            .map(|(id, link)| (id.clone(), link.key.clone()))
            .collect::<Vec<_>>();
        for (id, key) in departing {
            let shared = {
                let mut remaining = self.sources(&key).filter(|p| *p != &id).peekable();
                let shared = remaining.peek().is_some();
                let entry = self.entry(&key).ok_or(Error::Store)?;
                // Never silently substitute an older, divergent definition.
                if entry.carrier == Carrier::Synced
                    && shared
                    && !remaining.any(|p| {
                        self.links[p]
                            .base
                            .as_ref()
                            .is_some_and(|d| d.identical(&entry.definition))
                    })
                {
                    return Err(Error::Conflict);
                }

                shared
            };
            let entry = self.entries.get_mut(&key).ok_or(Error::Store)?;
            if entry.preferred.as_ref() == Some(&id) {
                entry.preferred = None;
            }
            if !shared {
                match entry.carrier {
                    Carrier::Synced
                        if request.configuration == ConfigurationDisposition::Localize =>
                    {
                        if entry.pending_delete {
                            return Err(Error::Conflict);
                        }
                        entry.carrier = Carrier::Localized;
                        entry.dirty = false;
                    }
                    Carrier::Synced if entry.dirty => return Err(Error::Conflict),
                    Carrier::Synced | Carrier::MissingUser => {
                        self.entries.remove(&key);
                    }
                    Carrier::User => (),
                    Carrier::Localized => return Err(Error::Store),
                }
            }
            self.links.get_mut(&id).ok_or(Error::Store)?.status = Status::Unlinked;
        }
        self.detached.insert(
            namespace.clone(),
            DetachRecord {
                decision: request.grant.clone(),
                completed: false,
            },
        );
        Ok(())
    }

    pub fn pending_detach(&self, namespace: &str) -> Option<&GrantDecision> {
        self.detached
            .get(namespace)
            .filter(|r| !r.completed)
            .map(|r| &r.decision)
    }

    /// Recover an interrupted decision without clearing denial records or
    /// assuming configuration retention authorizes traffic. The grant owner
    /// must recheck the snapshot, enforce newer denials and record its receipt
    /// by request ID before returning success. A failed attempt stays isolated.
    pub fn finish_detach(
        db: &mut Connection,
        namespace: &str,
        request_id: &str,
        apply: impl FnOnce(&GrantDecision) -> Result<()>,
    ) -> Result<()> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::finish_detach_in(&tx, namespace, request_id, apply)?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn finish_detach_in(
        tx: &Transaction<'_>,
        namespace: &str,
        request_id: &str,
        apply: impl FnOnce(&GrantDecision) -> Result<()>,
    ) -> Result<()> {
        let mut catalog = Self::load(tx)?;
        let receipt = catalog.detached.get_mut(namespace).ok_or(Error::Stale)?;
        if receipt.decision.request_id != request_id {
            return Err(Error::Stale);
        }
        if !receipt.completed {
            apply(&receipt.decision)?;
            receipt.completed = true;
            tx.execute(
                "UPDATE sync_ownership SET detached=? WHERE singleton=1",
                params![serde_json::to_vec(&catalog.detached)?],
            )?;
        }

        Ok(())
    }

    /// A fresh access check alone cannot restore upload rights. Compare the
    /// permitted versions first. Omission does not remove any local resource.
    pub fn recheck_access(
        &self,
        namespace: &str,
        grant: crate::source::Access,
        mut current: impl FnMut(&Pair) -> Option<Version>,
    ) -> Result<crate::source::Access> {
        if self.detached.contains_key(namespace) {
            return Err(Error::Detached);
        }
        for (pair, assoc) in &self.links {
            if pair.namespace_id != namespace || assoc.status != Status::Active {
                continue;
            }
            if let Some(base) = &assoc.base
                && grant
                    .scope
                    .as_ref()
                    .is_some_and(|filter| filter.matches(base.resource()))
                && current(pair) != assoc.version
            {
                return Err(Error::Stale);
            }
        }
        Ok(grant)
    }

    /// An explicit, independent local export. Only role-rendered YAML leaves
    /// the store. The external writer is responsible for destination consent.
    pub fn export_yaml(
        &self,
        key: &Key,
        render: impl FnOnce(&Entry) -> Option<Value>,
    ) -> Result<String> {
        let entry = self.entry(key).ok_or(Error::Invalid)?;
        if entry.carrier == Carrier::MissingUser {
            return Err(Error::MissingCarrier);
        }
        let document = render(entry).ok_or(Error::Validation)?;
        if &Key::from_resource(&document)? != key
            || document["apiVersion"] != "pathchord.io/v1"
            || !document["spec"].is_object()
            || document.as_object().is_none_or(|o| {
                o.keys()
                    .any(|k| !matches!(k.as_str(), "apiVersion" | "kind" | "metadata" | "spec"))
            })
        {
            return Err(Error::Validation);
        }
        serde_yaml::to_string(&document).map_err(|_| Error::Validation)
    }
}
