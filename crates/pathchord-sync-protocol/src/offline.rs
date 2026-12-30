//! Single-destination offline publication planner. Callers supply an authorized,
//! reconciled snapshot and validate wire schemas, signatures and local policy
//! separately. A draft upload is never a formal publication receipt.

use std::{
    collections::{HashMap, HashSet},
    fmt::Write,
};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::{jcs::canonicalize, merkle::commit_statement};

const MAX_REVISION: u64 = (1 << 53) - 1;

/// Never compare numeric revisions across two different scopes.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Version {
    pub namespace_id: String,
    pub epoch: String,
    pub revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Receipt {
    #[serde(flatten)]
    pub version: Version,
    pub commit_id: String,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceHead {
    pub revision: u64,
    pub commit_id: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Waiting,
    Ready,
    /// A send attempt is recorded. Query its receipt before retrying.
    Uncertain,
    Published,
    Held,
    Cancelled,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid synchronization record")]
    Invalid,
    #[error("different Namespace or Epoch")]
    WrongScope,
    #[error("missing or ineligible resource predecessor")]
    Parent,
    #[error("commit identifier already in use")]
    Duplicate,
    #[error("operation not available in this delivery state")]
    State,
    #[error("publication does not extend the current head")]
    Stale,
    #[error("receipt does not match the pending publication")]
    Receipt,
}

fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, byte)| match i {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

fn digest(value: &Value) -> Result<String, Error> {
    let mut result = String::with_capacity(64);
    for byte in Sha256::digest(canonicalize(value).map_err(|_| Error::Invalid)?) {
        write!(result, "{byte:02x}").expect("writing to a String");
    }
    Ok(result)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    commit: Value,
    status: Status,
    parents: HashSet<String>,
    changes: HashMap<String, bool>,
    receipt: Option<Receipt>,
    replacement: Option<String>,
}

/// A queue owns its immutable inputs, including offline signatures and held
/// ancestors. Only one formal delivery can be in flight for this linear head.
#[derive(Clone)]
pub struct OfflineQueue {
    head: Version,
    checkpoint: Option<String>,
    resources: HashMap<String, ResourceHead>,
    entries: HashMap<String, Entry>,
    // Dependency order is insertion order: forward references are rejected.
    order: Vec<String>,
    // The last unheld local writer of each resource.
    tips: HashMap<String, String>,
    sending: Option<(Receipt, Option<String>)>,
}

impl OfflineQueue {
    pub fn new(
        head: Version,
        checkpoint: Option<String>,
        resources: HashMap<String, ResourceHead>,
    ) -> Result<Self, Error> {
        if !is_uuid(&head.namespace_id)
            || !is_uuid(&head.epoch)
            || head.revision > MAX_REVISION
            || checkpoint.as_ref().is_some_and(|s| {
                head.revision == 0
                    || s.len() != 64
                    || !s
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            })
            || resources.iter().any(|(key, r)| {
                !is_uuid(key)
                    || !is_uuid(&r.commit_id)
                    || !(1..=head.revision).contains(&r.revision)
            })
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            head,
            checkpoint,
            resources,
            entries: HashMap::new(),
            tips: HashMap::new(),
            order: Vec::new(),
            sending: None,
        })
    }

    pub fn head(&self) -> &Version {
        &self.head
    }

    pub fn commit(&self, id: &str) -> Option<&Value> {
        self.entries.get(id).map(|e| &e.commit)
    }

    pub fn status(&self, id: &str) -> Option<Status> {
        let entry = self.entries.get(id)?;
        if entry.status == Status::Waiting
            && entry
                .parents
                .iter()
                .all(|p| self.entries[p].status == Status::Published)
        {
            return Some(Status::Ready);
        }
        Some(entry.status)
    }

    /// Append in dependency order. A predecessor must be the current writer
    /// of that exact resource, which also excludes forward references and cycles.
    pub fn enqueue(&mut self, commit: Value) -> Result<(), Error> {
        if commit["namespaceId"] != self.head.namespace_id || commit["epoch"] != self.head.epoch {
            return Err(Error::WrongScope);
        }
        let id = commit["commitId"]
            .as_str()
            .filter(|s| is_uuid(s))
            .ok_or(Error::Invalid)?
            .to_owned();
        if self.entries.contains_key(&id) || self.resources.values().any(|r| r.commit_id == id) {
            return Err(Error::Duplicate);
        }
        if ["genesis", "revocation", "repair", "authority"]
            .iter()
            .any(|key| commit.get(key).is_some())
            || !commit["signatures"].is_array()
            || commit_statement(&commit).is_none()
        {
            return Err(Error::Invalid);
        }
        let mut parents = HashSet::new();
        let mut changes = HashMap::new();
        for change in commit["changes"].as_array().ok_or(Error::Invalid)? {
            let key = change["resourceId"]
                .as_str()
                .filter(|s| is_uuid(s))
                .ok_or(Error::Invalid)?;
            let action = change["operation"].as_str().ok_or(Error::Invalid)?;
            let delete = action == "delete";
            let payload = &change["content"];
            if !change["groupId"].as_str().is_some_and(is_uuid)
                || !matches!(action, "create" | "update" | "delete" | "restore")
                || (delete && !payload.is_null())
                || (!delete && !payload.is_object())
                || changes.insert(key.to_owned(), delete).is_some()
            {
                return Err(Error::Invalid);
            }
            let base = change.get("base").ok_or(Error::Parent)?;
            let tip = self.tips.get(key);
            let published = self.resources.get(key);
            if action == "create" {
                if !base.is_null() || tip.is_some() || published.is_some() {
                    return Err(Error::Parent);
                }
                continue;
            }
            if base.as_object().is_none_or(|obj| obj.len() != 1) {
                return Err(Error::Parent);
            }
            let deleted = if let Some(parent) = tip {
                if base["commitId"] != *parent {
                    return Err(Error::Parent);
                }
                parents.insert(parent.clone());
                self.entries[parent].changes[key]
            } else {
                let current = published.ok_or(Error::Parent)?;
                if base["commitId"] != current.commit_id && base["revision"] != current.revision {
                    return Err(Error::Parent);
                }
                current.deleted
            };
            if (action == "restore") != deleted {
                return Err(Error::Parent);
            }
        }
        for key in changes.keys() {
            self.tips.insert(key.clone(), id.clone());
        }
        self.order.push(id.clone());
        self.entries.insert(
            id,
            Entry {
                commit,
                status: Status::Waiting,
                parents,
                changes,
                receipt: None,
                replacement: None,
            },
        );
        Ok(())
    }

    /// Bind the immutable delivery and expected receipt before handing bytes
    /// to a transport. This does not advance the local publication head.
    pub fn begin(&mut self, body: &Value) -> Result<(), Error> {
        let candidate: Version =
            serde_json::from_value(body["candidate"].clone()).map_err(|_| Error::Invalid)?;
        let commit = &body["commit"];
        let id = commit["commitId"].as_str().ok_or(Error::Invalid)?;
        if self.sending.is_some() || self.status(id) != Some(Status::Ready) {
            return Err(Error::State);
        }
        let entry = &self.entries[id];
        if candidate.namespace_id != self.head.namespace_id || candidate.epoch != self.head.epoch {
            return Err(Error::WrongScope);
        }
        if candidate.revision != self.head.revision + 1 || candidate.revision > MAX_REVISION {
            return Err(Error::Stale);
        }
        if body["operation"] != "publish"
            || body.get("checkpoint").is_none()
            || !commit["signatures"].is_array()
        {
            return Err(Error::Invalid);
        }
        let mut unsigned = commit.clone();
        if entry.commit["signatures"]
            .as_array()
            .is_some_and(Vec::is_empty)
        {
            unsigned["signatures"] = Value::Array(Vec::new());
        }
        if unsigned != entry.commit {
            return Err(Error::Invalid);
        }
        let checkpoint = if let Some(previous) = &self.checkpoint {
            let mut statement = body["checkpoint"].clone();
            if statement["parentDigest"] != *previous
                || statement["revision"] != candidate.revision
                || statement["epoch"] != candidate.epoch
                || statement["namespaceId"] != candidate.namespace_id
                || statement["commitId"] != id
                || statement.get("genesis").is_some()
                || statement["root"] != commit_statement(commit).ok_or(Error::Invalid)?["root"]
                || !has_signature(commit, "commit")
                || !has_signature(&statement, "checkpoint")
            {
                return Err(Error::Stale);
            }
            statement
                .as_object_mut()
                .ok_or(Error::Invalid)?
                .remove("signatures");
            Some(digest(&statement)?)
        } else {
            if !body["checkpoint"].is_null() {
                return Err(Error::Invalid);
            }
            None
        };
        self.sending = Some((
            Receipt {
                version: candidate,
                commit_id: id.to_owned(),
                digest: digest(body)?,
            },
            checkpoint,
        ));
        self.entries.get_mut(id).expect("checked above").status = Status::Uncertain;
        Ok(())
    }

    /// Only a matching formal receipt advances both the head and all changes.
    pub fn acknowledge(&mut self, receipt: &Receipt) -> Result<(), Error> {
        let id = &receipt.commit_id;
        let entry = self.entries.get_mut(id).ok_or(Error::Receipt)?;
        if entry.receipt.as_ref() == Some(receipt) {
            return Ok(());
        }
        let (expected, _) = self.sending.as_ref().ok_or(Error::Receipt)?;
        if expected != receipt {
            return Err(Error::Receipt);
        }
        let (_, checkpoint) = self.sending.take().expect("checked above");
        self.head = receipt.version.clone();
        self.checkpoint = checkpoint;
        for (key, deleted) in &entry.changes {
            self.resources.insert(
                key.clone(),
                ResourceHead {
                    revision: self.head.revision,
                    commit_id: id.clone(),
                    deleted: *deleted,
                },
            );
            if self.tips.get(key) == Some(id) {
                self.tips.remove(key);
            }
        }
        entry.status = Status::Published;
        entry.receipt = Some(receipt.clone());
        Ok(())
    }

    /// Cancel an unsent commit, preserving it and holding its transitive
    /// descendants. In-flight submissions require receipt reconciliation.
    pub fn cancel(&mut self, id: &str) -> Result<(), Error> {
        if !matches!(
            self.status(id),
            Some(Status::Ready | Status::Waiting | Status::Held)
        ) {
            return Err(Error::State);
        }
        self.hold_chain(id, Status::Cancelled);
        Ok(())
    }

    /// Use only after an authoritative refusal or a rejected proposal.
    /// A timeout or missing receipt must leave the request uncertain.
    pub fn reject(&mut self, id: &str) -> Result<(), Error> {
        match self.status(id) {
            Some(Status::Ready | Status::Waiting) => (),
            Some(Status::Uncertain) => self.sending = None,
            _ => return Err(Error::State),
        }
        self.hold_chain(id, Status::Held);
        Ok(())
    }

    fn hold_chain(&mut self, id: &str, status: Status) {
        self.entries.get_mut(id).expect("checked above").status = status;
        self.tips.clear();
        // Rebuild active tips in one pass. Cancelling the newest edit must
        // expose an older unsubmitted writer, not the published predecessor.
        for key in &self.order {
            let entry = &self.entries[key];
            if !matches!(entry.status, Status::Waiting | Status::Uncertain) {
                continue;
            }
            if entry
                .parents
                .iter()
                .any(|p| matches!(self.entries[p].status, Status::Held | Status::Cancelled))
            {
                self.entries.get_mut(key).expect("recorded commit").status = Status::Held;
                continue;
            }
            for resource in entry.changes.keys() {
                self.tips.insert(resource.clone(), key.clone());
            }
        }
    }

    /// Local order, including held and accepted entries, for delivery
    /// reconciliation and retained evidence.
    pub fn ids(&self) -> impl Iterator<Item = &str> {
        self.order.iter().map(String::as_str)
    }

    /// Append locally approved signatures to the exact immutable Commit.
    /// Existing approvals cannot be replaced or attached to changed input.
    pub fn attach(&mut self, mut signed: Value) -> Result<(), Error> {
        let id = signed["commitId"]
            .as_str()
            .ok_or(Error::Invalid)?
            .to_owned();
        if !matches!(self.status(&id), Some(Status::Ready | Status::Waiting)) {
            return Err(Error::State);
        }
        let entry = self.entries.get_mut(&id).ok_or(Error::State)?;
        let signatures = signed.get_mut("signatures").ok_or(Error::Invalid)?.take();
        let new = signatures.as_array().ok_or(Error::Invalid)?;
        let old = entry.commit["signatures"]
            .as_array()
            .ok_or(Error::Invalid)?;
        if new.len() <= old.len()
            || new.len() > 32
            || !new.starts_with(old)
            || new[old.len()..].iter().any(|s| s["purpose"] != "commit")
        {
            return Err(Error::Invalid);
        }
        signed["signatures"] = entry.commit["signatures"].clone();
        if signed != entry.commit {
            return Err(Error::Invalid);
        }
        entry.commit["signatures"] = signatures;
        Ok(())
    }

    /// Pause a whole Commit and its dependent chain. An in-flight entry
    /// remains uncertain until a matching receipt or authoritative refusal.
    pub fn hold(&mut self, id: &str) -> Result<(), Error> {
        match self.status(id) {
            Some(Status::Ready | Status::Waiting) => self.hold_chain(id, Status::Held),
            Some(Status::Uncertain) => {
                let children: Vec<_> = self
                    .order
                    .iter()
                    .filter(|key| {
                        let entry = &self.entries[*key];
                        entry.status == Status::Waiting && entry.parents.contains(id)
                    })
                    .cloned()
                    .collect();
                for child in children {
                    self.hold_chain(&child, Status::Held);
                }
            }
            Some(Status::Held | Status::Cancelled | Status::Published) => (),
            None => return Err(Error::Invalid),
        }
        Ok(())
    }

    /// Reconcile an independently validated formal snapshot. The caller
    /// supplies current base evidence for every affected resource. Missing
    /// evidence holds dependent work and never implies remote deletion.
    pub fn refresh(
        &mut self,
        head: Version,
        checkpoint: Option<String>,
        resources: HashMap<String, ResourceHead>,
    ) -> Result<(), Error> {
        if head.namespace_id != self.head.namespace_id || head.epoch != self.head.epoch {
            return Err(Error::WrongScope);
        }
        if self.sending.is_some() {
            return Err(Error::State);
        }
        if head.revision < self.head.revision
            || (self.checkpoint.is_some() && checkpoint.is_none())
            || (head.revision == self.head.revision && checkpoint != self.checkpoint)
        {
            return Err(Error::Stale);
        }
        let current = Self::new(head, checkpoint, resources)?;
        for (id, new) in &current.resources {
            if self.resources.get(id).is_some_and(|old| {
                new.revision < old.revision || (new.revision == old.revision && new != old)
            }) {
                return Err(Error::Stale);
            }
        }
        for id in self.order.clone() {
            let entry = &self.entries[&id];
            if entry.status != Status::Waiting {
                continue;
            }
            let stale = entry.commit["changes"]
                .as_array()
                .ok_or(Error::Invalid)?
                .iter()
                .any(|change| {
                    let resource = change["resourceId"].as_str().expect("validated at enqueue");
                    let base = &change["base"];
                    if base.is_null() {
                        return current.resources.contains_key(resource);
                    }
                    if let Some(parent) = base["commitId"].as_str()
                        && entry.parents.contains(parent)
                        && self.entries[parent].status == Status::Waiting
                    {
                        return false;
                    }
                    current.resources.get(resource).is_none_or(|record| {
                        (base["revision"] != record.revision
                            && base["commitId"] != record.commit_id)
                            || (change["operation"] == "restore") != record.deleted
                    })
                });
            if stale {
                self.hold_chain(&id, Status::Held);
            }
        }
        self.head = current.head;
        self.checkpoint = current.checkpoint;
        self.resources.extend(current.resources);
        Ok(())
    }

    pub fn replacement(&self, id: &str) -> Option<&str> {
        self.entries.get(id)?.replacement.as_deref()
    }

    /// A reviewed reconstruction is a separate unsigned commit with fresh
    /// ancestry. Original evidence is retained for inspection.
    pub fn reconstruct(&mut self, original: &str, replacement: Value) -> Result<(), Error> {
        let entry = self.entries.get(original).ok_or(Error::State)?;
        if entry.status != Status::Held || entry.replacement.is_some() {
            return Err(Error::State);
        }
        if !replacement["changes"].as_array().is_some_and(|edits| {
            edits.iter().any(|edit| {
                edit["resourceId"]
                    .as_str()
                    .is_some_and(|key| entry.changes.contains_key(key))
            })
        }) {
            return Err(Error::Invalid);
        }
        if !replacement["signatures"]
            .as_array()
            .is_some_and(Vec::is_empty)
        {
            return Err(Error::Invalid);
        }
        let id = replacement["commitId"]
            .as_str()
            .ok_or(Error::Invalid)?
            .to_owned();
        self.enqueue(replacement)?;
        self.entries
            .get_mut(original)
            .expect("checked above")
            .replacement = Some(id);
        Ok(())
    }
}

fn has_signature(statement: &Value, purpose: &str) -> bool {
    statement["signatures"]
        .as_array()
        .is_some_and(|sigs| sigs.iter().any(|s| s["purpose"] == purpose))
}

/// Local-only persistence codec. Keep derived parent, tip and payload maps
/// out of wire DTOs. Replay active work against its formal predecessors when
/// loading so inconsistency fails closed before any transfer.
pub mod snapshot {
    use super::*;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Saved {
        head: Version,
        checkpoint: Option<String>,
        resources: HashMap<String, ResourceHead>,
        ordered: Vec<Entry>,
        sending: Option<(Receipt, Option<String>)>,
    }
    pub fn serialize<S: serde::Serializer>(
        queue: &OfflineQueue,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        Saved {
            head: queue.head.clone(),
            checkpoint: queue.checkpoint.clone(),
            resources: queue.resources.clone(),
            ordered: queue
                .order
                .iter()
                .map(|id| queue.entries[id].clone())
                .collect(),
            sending: queue.sending.clone(),
        }
        .serialize(serializer)
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<OfflineQueue, D::Error> {
        use serde::de::Error as _;
        let saved = Saved::deserialize(deserializer)?;
        let invalid = || D::Error::custom("inconsistent offline queue");
        let mut queue = OfflineQueue::new(saved.head, saved.checkpoint, saved.resources)
            .map_err(|_| invalid())?;
        let mut sending = saved.sending;
        for entry in saved.ordered {
            let id = entry.commit["commitId"]
                .as_str()
                .filter(|s| is_uuid(s))
                .ok_or_else(invalid)?
                .to_owned();
            if entry.commit["namespaceId"] != queue.head.namespace_id
                || entry.commit["epoch"] != queue.head.epoch
                || queue.entries.contains_key(&id)
            {
                return Err(invalid());
            }
            match entry.status {
                Status::Waiting | Status::Uncertain => {
                    queue.enqueue(entry.commit).map_err(|_| invalid())?;
                    if entry.status == Status::Uncertain {
                        let expected = sending.take().ok_or_else(invalid)?;
                        if expected.0.commit_id != id
                            || expected.0.version.namespace_id != queue.head.namespace_id
                            || expected.0.version.epoch != queue.head.epoch
                            || expected.0.version.revision != queue.head.revision + 1
                            || queue.status(&id) != Some(Status::Ready)
                        {
                            return Err(invalid());
                        }
                        queue.sending = Some(expected);
                        queue.entries.get_mut(&id).ok_or_else(invalid)?.status = Status::Uncertain;
                    }
                }
                Status::Ready => return Err(invalid()),
                Status::Cancelled | Status::Published | Status::Held => {
                    if (entry.status == Status::Published) != entry.receipt.is_some()
                        || entry.receipt.as_ref().is_some_and(|r| {
                            r.commit_id != id
                                || r.version.namespace_id != queue.head.namespace_id
                                || r.version.epoch != queue.head.epoch
                                || r.version.revision > queue.head.revision
                        })
                    {
                        return Err(invalid());
                    }
                    queue.order.push(id.clone());
                    queue.entries.insert(id, entry);
                }
            }
        }
        if sending.is_some() {
            return Err(invalid());
        }
        Ok(queue)
    }
}
