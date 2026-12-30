//! Local delivery journal per Namespace and Epoch. The transport must never
//! receive a body before the corresponding uncertain state is durable.
//! Credentials, server addresses and signing keys stay outside the journal.
use crate::ownership::{Catalog, Pair};
use pathchord_sync_protocol::{
    approval::{Policy, verify},
    jcs::canonicalize,
    merkle::commit_statement,
    offline::{self, OfflineQueue, Receipt, ResourceHead, Status, Version},
    ssh::{PublicKey, Purpose},
};
use rusqlite::{Connection, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("delivery journal missing, corrupt or unavailable")]
    Store,
    #[error("outbox changed since review")]
    Stale,
    #[error("resource explicitly unlinked")]
    Unlinked,
    #[error("only receipt reconciliation is available")]
    Uncertain,
    #[error("delivery already accepted")]
    Accepted,
    #[error("current access or publication approval unavailable")]
    Denied,
    #[error(transparent)]
    Queue(#[from] offline::Error),
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}

#[derive(Clone)]
pub struct Snapshot {
    pub head: Version,
    pub checkpoint: Option<String>,
    pub resources: HashMap<String, ResourceHead>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Operation {
    Proposal,
    Publish,
}

/// Opaque identifiers suffice for GET receipt lookup, even after an unlink.
/// Never include access tokens, payloads or signatures in this request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lookup {
    pub namespace_id: String,
    pub epoch: String,
    pub commit_id: String,
    pub operation: Operation,
    pub request_id: String,
}
impl Lookup {
    pub fn path(&self) -> String {
        let operation = match self.operation {
            Operation::Proposal => "proposal",
            Operation::Publish => "publish",
        };
        format!(
            "/api/v1/namespaces/{}/receipts/{}?epoch={}&operation={operation}&requestId={}",
            self.namespace_id, self.commit_id, self.epoch, self.request_id
        )
    }
}

/// A one-shot outbound request. For formal writes the host sends if_match
/// and the request ID in the corresponding HTTP headers.
pub struct Dispatch {
    pub lookup: Lookup,
    pub body: Value,
    pub if_match: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Delivery {
    lookup: Lookup,
    digest: String,
    /// The signed candidate is retained as evidence. It is never returned
    /// as a retry body for a request whose outcome is unknown.
    publication: Option<Value>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    #[serde(with = "offline::snapshot")]
    queue: OfflineQueue,
    uncertain: BTreeMap<String, Delivery>,
    proposals: BTreeMap<String, Delivery>,
    published: BTreeMap<String, Delivery>,
    refused: Vec<Delivery>,
}
impl State {
    fn linked(&self, catalog: &Catalog, commit: &Value) -> Result<()> {
        for change in commit["changes"]
            .as_array()
            .ok_or(offline::Error::Invalid)?
        {
            let pair = Pair {
                namespace_id: self.queue.head().namespace_id.clone(),
                resource_id: change["resourceId"]
                    .as_str()
                    .ok_or(offline::Error::Invalid)?
                    .into(),
            };
            if catalog.is_unlinked(&pair) {
                return Err(Error::Unlinked);
            }
        }
        Ok(())
    }
    fn available(&self, id: &str) -> Result<()> {
        if self.uncertain.contains_key(id) {
            return Err(Error::Uncertain);
        }
        if self.published.contains_key(id) {
            return Err(Error::Accepted);
        }
        Ok(())
    }
}

fn digest(value: &Value) -> Result<String> {
    use std::fmt::Write;
    let mut result = String::new();
    for b in Sha256::digest(canonicalize(value).map_err(|_| offline::Error::Invalid)?) {
        write!(result, "{b:02x}").unwrap();
    }
    Ok(result)
}
fn request_id() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| Error::Store)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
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

pub struct Outbox {
    state: State,
    generation: i64,
}
impl Outbox {
    /// Use the same private connection as Catalog and Workspace.
    pub fn create(db: &mut Connection, base: Snapshot) -> Result<Self> {
        let tx = db.transaction()?;
        let result = Self::create_in(&tx, base)?;
        tx.commit()?;
        Ok(result)
    }
    pub(crate) fn create_in(tx: &Transaction<'_>, base: Snapshot) -> Result<Self> {
        let queue = OfflineQueue::new(base.head, base.checkpoint, base.resources)?;
        let state = State {
            queue,
            uncertain: BTreeMap::new(),
            proposals: BTreeMap::new(),
            published: BTreeMap::new(),
            refused: vec![],
        };
        Catalog::load(tx).map_err(|_| Error::Store)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS sync_outbox (
          namespace TEXT NOT NULL,epoch TEXT NOT NULL,generation INTEGER NOT NULL,
          state BLOB NOT NULL,checksum BLOB NOT NULL,PRIMARY KEY(namespace,epoch))",
        )?;
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::Store)?;
        let head = state.queue.head();
        tx.execute(
            "INSERT INTO sync_outbox VALUES(?,?,0,?,?)",
            params![
                head.namespace_id,
                head.epoch,
                bytes,
                Sha256::digest(&bytes).as_slice()
            ],
        )?;
        Ok(Self {
            state,
            generation: 0,
        })
    }
    pub fn open(db: &Connection, namespace: &str, epoch: &str) -> Result<Self> {
        let (generation, bytes, checksum): (i64, Vec<u8>, Vec<u8>) = db.query_row(
            "SELECT generation,state,checksum FROM sync_outbox WHERE namespace=? AND epoch=?",
            params![namespace, epoch],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
        if generation < 0 || Sha256::digest(&bytes).as_slice() != checksum {
            return Err(Error::Store);
        }
        let state: State = serde_json::from_slice(&bytes).map_err(|_| Error::Store)?;
        let head = state.queue.head();
        if head.namespace_id != namespace || head.epoch != epoch {
            return Err(Error::Store);
        }
        Ok(Self { state, generation })
    }
    fn save(&self, tx: &Transaction<'_>, next: &State) -> Result<i64> {
        let head = self.state.queue.head();
        let generation = self.generation.checked_add(1).ok_or(Error::Store)?;
        let bytes = serde_json::to_vec(next).map_err(|_| Error::Store)?;
        if tx.execute("UPDATE sync_outbox SET generation=?,state=?,checksum=? WHERE namespace=? AND epoch=? AND generation=?",
            params![generation,bytes,Sha256::digest(&bytes).as_slice(),head.namespace_id,head.epoch,self.generation])?!=1{
            return Err(Error::Stale)
        }
        Ok(generation)
    }
    fn apply<T>(
        &mut self,
        db: &mut Connection,
        update: impl FnOnce(&mut State, &Catalog) -> Result<T>,
    ) -> Result<T> {
        self.apply_checked(db, |s, catalog, _| update(s, catalog))
    }

    fn apply_checked<T>(
        &mut self,
        db: &mut Connection,
        update: impl FnOnce(&mut State, &Catalog, &Transaction<'_>) -> Result<T>,
    ) -> Result<T> {
        let tx = db.transaction()?;
        let catalog = Catalog::load(&tx).map_err(|_| Error::Store)?;
        let mut next = self.state.clone();
        let result = update(&mut next, &catalog, &tx)?;
        let generation = self.save(&tx, &next)?;
        tx.commit()?;
        self.generation = generation;
        self.state = next;
        Ok(result)
    }

    pub fn queue(&self) -> &OfflineQueue {
        &self.state.queue
    }

    pub fn enqueue(&mut self, db: &mut Connection, commit: Value) -> Result<()> {
        self.apply(db, |s, catalog| {
            s.linked(catalog, &commit)?;
            s.queue.enqueue(commit)?;
            Ok(())
        })
    }
    /// Persist offline approvals only for the exact immutable statement.
    /// The publisher still checks current authority and both purposes.
    pub fn attach(
        &mut self,
        db: &mut Connection,
        signed: Value,
        keys: &[PublicKey],
        policy: &Policy,
    ) -> Result<()> {
        let statement = commit_statement(&signed).ok_or(offline::Error::Invalid)?;
        let report = verify(
            Purpose::Commit,
            &statement,
            &signed["signatures"],
            keys,
            policy,
        )
        .map_err(|_| Error::Denied)?;
        if report.signers.is_empty() {
            return Err(Error::Denied);
        }
        self.apply(db, |s, catalog| {
            s.available(signed["commitId"].as_str().ok_or(offline::Error::Invalid)?)?;
            s.linked(catalog, &signed)?;
            s.queue.attach(signed)?;
            Ok(())
        })
    }
    pub fn reconstruct(&mut self, db: &mut Connection, id: &str, replacement: Value) -> Result<()> {
        self.apply(db, |s, catalog| {
            s.available(id)?;
            s.linked(catalog, &replacement)?;
            s.queue.reconstruct(id, replacement)?;
            Ok(())
        })
    }
    pub fn cancel(&mut self, db: &mut Connection, id: &str) -> Result<()> {
        self.apply(db, |s, _| {
            s.available(id)?;
            if s.proposals.contains_key(id) {
                return Err(Error::Accepted);
            }
            s.queue.cancel(id)?;
            Ok(())
        })
    }
    pub fn lookup(&self, id: &str) -> Option<&Lookup> {
        self.state.uncertain.get(id).map(|d| &d.lookup)
    }
    pub fn accepted(&self, id: &str, operation: Operation) -> Option<&Lookup> {
        match operation {
            Operation::Proposal => &self.state.proposals,
            Operation::Publish => &self.state.published,
        }
        .get(id)
        .map(|d| &d.lookup)
    }

    /// The callback fetches and validates the *current* destination, Token
    /// rights, projection, signatures and remote heads. A timer or a previous
    /// successful publication is not a reusable authorization. No SQLite
    /// write lock is held during the callback. Stale writers fail the CAS.
    pub fn prepare(
        &mut self,
        db: &mut Connection,
        id: &str,
        reconcile: impl FnOnce(&Version, &Value) -> Result<(Snapshot, Submission)>,
    ) -> Result<Dispatch> {
        self.state.available(id)?;
        if self.state.queue.status(id) != Some(Status::Ready) {
            return Err(offline::Error::State.into());
        }
        let commit = self.state.queue.commit(id).ok_or(offline::Error::Invalid)?;
        self.state
            .linked(&Catalog::load(db).map_err(|_| Error::Store)?, commit)?;
        let revision = crate::recovery::check_queue(db, self.state.queue.head(), commit)
            .map_err(|_| Error::Denied)?;
        let (remote, submission) = reconcile(self.state.queue.head(), commit)?;
        // Commit holds before reporting a stale candidate. A failed send
        // must not discard evidence that invalidated the previous ancestry.
        self.apply(db, |s, _| {
            s.queue
                .refresh(remote.head, remote.checkpoint, remote.resources)?;
            Ok(())
        })?;
        self.apply_checked(db, |s, catalog, tx| {
            if s.queue.status(id) != Some(Status::Ready) {
                return Err(offline::Error::Stale.into());
            }
            let commit = s.queue.commit(id).ok_or(offline::Error::Invalid)?;
            s.linked(catalog, commit)?;
            if crate::recovery::check_queue(tx, s.queue.head(), commit)
                .map_err(|_| Error::Denied)?
                != revision
            {
                return Err(Error::Denied);
            }
            let (operation, body, if_match, hash) = match submission {
                Submission::Proposal => {
                    if s.proposals.contains_key(id) {
                        return Err(Error::Accepted);
                    }
                    (
                        Operation::Proposal,
                        commit.clone(),
                        None,
                        digest(&commit_statement(commit).ok_or(offline::Error::Invalid)?)?,
                    )
                }
                Submission::Publish { body, if_match } => {
                    if body["commit"] != *commit || if_match.is_empty() || if_match == "*" {
                        return Err(offline::Error::Invalid.into());
                    }
                    s.queue.begin(&body)?;
                    let hash = digest(&body)?;
                    (Operation::Publish, body, Some(if_match), hash)
                }
            };
            let head = s.queue.head();
            let lookup = Lookup {
                namespace_id: head.namespace_id.clone(),
                epoch: head.epoch.clone(),
                commit_id: id.into(),
                operation,
                request_id: request_id()?,
            };
            let delivery = Delivery {
                lookup: lookup.clone(),
                digest: hash,
                publication: (operation == Operation::Publish).then(|| body.clone()),
            };
            s.uncertain.insert(id.into(), delivery);
            Ok(Dispatch {
                lookup,
                body,
                if_match,
            })
        })
    }

    /// Resolve a send with the original server receipt. Failed lookups and
    /// connection errors do not call this method and cannot clear a hold.
    pub fn acknowledge(
        &mut self,
        db: &mut Connection,
        request: &Lookup,
        receipt: &Value,
    ) -> Result<()> {
        self.apply(db, |s, _| {
            let id = &request.commit_id;
            let accepted = match request.operation {
                Operation::Proposal => &mut s.proposals,
                Operation::Publish => &mut s.published,
            };
            let previous = accepted.get(id);
            let delivery = previous
                .or_else(|| s.uncertain.get(id))
                .ok_or(offline::Error::Receipt)?;
            if &delivery.lookup != request
                || receipt["namespaceId"] != request.namespace_id
                || receipt["epoch"] != request.epoch
                || receipt["commitId"] != *id
                || receipt["digest"] != delivery.digest
            {
                return Err(offline::Error::Receipt.into());
            }
            match request.operation {
                Operation::Publish => {
                    let formal: Receipt = serde_json::from_value(receipt.clone())
                        .map_err(|_| offline::Error::Receipt)?;
                    s.queue.acknowledge(&formal)?;
                }
                Operation::Proposal if receipt.get("revision").is_some() => {
                    return Err(offline::Error::Receipt.into());
                }
                Operation::Proposal => (),
            }
            if previous.is_none() {
                accepted.insert(
                    id.clone(),
                    s.uncertain.remove(id).ok_or(offline::Error::Receipt)?,
                );
            }
            Ok(())
        })
    }

    /// An explicit, authoritative refusal of this exact submission. A 404
    /// from receipt lookup or a lost response is never such a refusal.
    pub fn refused(&mut self, db: &mut Connection, request: &Lookup) -> Result<()> {
        self.apply(db, |s, _| {
            let id = &request.commit_id;
            let delivery = s
                .uncertain
                .remove(id)
                .filter(|d| &d.lookup == request)
                .ok_or(offline::Error::Receipt)?;
            s.queue.reject(id)?;
            s.refused.push(delivery);
            Ok(())
        })
    }
}

pub enum Submission {
    Proposal,
    Publish { body: Value, if_match: String },
}

/// Attach a newly prepared draft to a caller-owned publication transaction.
/// Discard any cached outbox handle and reopen after committing.
pub fn enqueue_in(tx: &Transaction<'_>, commit: Value) -> Result<()> {
    let ns = commit["namespaceId"]
        .as_str()
        .ok_or(offline::Error::Invalid)?;
    let epoch = commit["epoch"].as_str().ok_or(offline::Error::Invalid)?;
    let mut outbox = Outbox::open(tx, ns, epoch)?;
    outbox
        .state
        .linked(&Catalog::load(tx).map_err(|_| Error::Store)?, &commit)?;
    outbox.state.queue.enqueue(commit)?;
    outbox.save(tx, &outbox.state)?;
    Ok(())
}

/// Call after Catalog::apply_in and before the workspace transaction commits.
/// Rebinding a pair never reverses a previously established Commit hold.
pub fn hold_unlinked(tx: &Transaction<'_>, catalog: &Catalog) -> Result<()> {
    let exists: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='sync_outbox')",
        [],
        |r| r.get(0),
    )?;
    if !exists {
        return Ok(());
    }
    let keys = tx
        .prepare("SELECT namespace,epoch FROM sync_outbox")?
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (ns, epoch) in keys {
        let mut outbox = Outbox::open(tx, &ns, &epoch)?;
        let mut holds = Vec::new();
        for id in outbox.queue().ids() {
            if !matches!(
                outbox.queue().status(id),
                Some(Status::Ready | Status::Waiting | Status::Uncertain)
            ) {
                continue;
            }
            let commit = outbox.queue().commit(id).ok_or(Error::Store)?;
            match outbox.state.linked(catalog, commit) {
                Ok(()) => (),
                Err(Error::Unlinked) => holds.push(id.to_owned()),
                Err(e) => return Err(e),
            }
        }
        if holds.is_empty() {
            continue;
        }
        for id in holds {
            outbox.state.queue.hold(&id)?;
        }
        outbox.save(tx, &outbox.state)?;
    }
    Ok(())
}
