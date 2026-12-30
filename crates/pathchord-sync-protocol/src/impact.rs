//! Device-local impact index. Each observation comes from the local verifier
//! at the accepted checkpoint, never a remote timestamp or claimed signer.
use crate::trust::{Digest, Fingerprint, LocalTrust, Operation, Scope};
use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid or stale review selection")]
    Selection,
    #[error("approval is not authorized by the accepted history")]
    Authority,
    #[error("review index unavailable")]
    Storage(#[from] rusqlite::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject {
    pub resource: String,
    pub digest: Digest,
    pub device: Option<String>,
}
impl Subject {
    fn operation(&self) -> Operation {
        Operation::Approve(if self.device.is_some() {
            Scope::Device
        } else {
            Scope::Configuration
        })
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    id: i64,
    pub epoch: String,
    pub revision: u64,
    pub subject: Subject,
    pub applied: bool,
    pub pending_review: bool,
    pub withdrawn: bool,
}
pub struct Report {
    pub records: Vec<Impact>,
    pub complete: bool,
}
pub enum Decision {
    Keep,
    /// A verified replacement approval binds the exact reviewed subjects.
    /// Acceptance never activates an outstanding proposal.
    Reapprove {
        signer: Fingerprint,
        head: Digest,
    },
    Withdraw,
}
pub struct ReviewIndex {
    db: Connection,
    namespace: String,
}

impl ReviewIndex {
    pub fn open(db: Connection, namespace: &str) -> Result<Self, Error> {
        if namespace.is_empty() {
            return Err(Error::Selection);
        }
        db.execute_batch("CREATE TABLE IF NOT EXISTS review_coverage(ns TEXT PRIMARY KEY, complete INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS impacts(
         id INTEGER PRIMARY KEY, ns TEXT NOT NULL, epoch TEXT NOT NULL, revision INTEGER NOT NULL,
         resource TEXT NOT NULL, digest BLOB NOT NULL, device TEXT,
         applied INTEGER NOT NULL, pending INTEGER NOT NULL DEFAULT 0, withdrawn INTEGER NOT NULL DEFAULT 0,
         UNIQUE(ns,epoch,revision,resource));
        CREATE TABLE IF NOT EXISTS approvals(
         item INTEGER NOT NULL REFERENCES impacts(id), signer BLOB NOT NULL, head BLOB NOT NULL,
         current INTEGER NOT NULL, PRIMARY KEY(item,signer,head));
        CREATE INDEX IF NOT EXISTS by_signer ON approvals(signer,item);
        CREATE TABLE IF NOT EXISTS compromises(ns TEXT NOT NULL, signer BLOB NOT NULL, PRIMARY KEY(ns,signer));
        CREATE TABLE IF NOT EXISTS review_log(item INTEGER NOT NULL,decision TEXT NOT NULL,signer BLOB,head BLOB);")?;
        Ok(Self {
            db,
            namespace: namespace.into(),
        })
    }

    pub fn set_history_coverage(&self, complete: bool) -> Result<(), Error> {
        self.db.execute(
            "INSERT OR REPLACE INTO review_coverage VALUES(?,?)",
            params![self.namespace, complete],
        )?;
        Ok(())
    }

    pub fn record(
        &mut self,
        trust: &LocalTrust,
        subject: &Subject,
        signer: Fingerprint,
        applied: bool,
    ) -> Result<(), Error> {
        let head = trust.head().ok_or(Error::Authority)?;
        if trust.namespace_id() != self.namespace
            || trust.suspended()
            || !trust.permits(signer, subject.operation())
            || subject.resource.is_empty()
        {
            return Err(Error::Authority);
        }
        let tx = self.db.transaction()?;
        if compromised(&tx, &self.namespace, signer)? {
            return Err(Error::Authority);
        }
        tx.execute("INSERT INTO impacts(ns,epoch,revision,resource,digest,device,applied) VALUES(?,?,?,?,?,?,?)",
            params![self.namespace,trust.epoch(),i64::try_from(head.revision).map_err(|_|Error::Selection)?,subject.resource,subject.digest,subject.device,applied])?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO approvals VALUES(?,?,?,1)",
            params![id, signer.0, head.digest],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn accepted_before_removal(
        &self,
        subject: &Subject,
        signer: Fingerprint,
        head: Digest,
    ) -> Result<bool, Error> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM impacts i JOIN approvals a ON a.item=i.id
          WHERE ns=? AND resource=? AND digest=? AND device IS ?
          AND signer=? AND head=? AND applied=1 AND withdrawn=0 AND pending=0 AND current=1)",
            params![
                self.namespace,
                subject.resource,
                subject.digest,
                subject.device,
                signer.0,
                head
            ],
            |r| r.get(0),
        )?)
    }

    pub fn compromise(&mut self, trust: &mut LocalTrust, key: Fingerprint) -> Result<(), Error> {
        if trust.namespace_id() != self.namespace {
            return Err(Error::Selection);
        }
        let tx = self.db.transaction()?;
        if tx.execute(
            "INSERT OR IGNORE INTO compromises VALUES(?,?)",
            params![self.namespace, key.0],
        )? == 1
        {
            tx.execute(
                "UPDATE impacts SET pending=1 WHERE ns=? AND withdrawn=0 AND id IN
                (SELECT item FROM approvals WHERE signer=? AND current=1)",
                params![self.namespace, key.0],
            )?;
        }
        tx.commit()?;
        trust.compromise(key);
        Ok(())
    }

    pub fn restore_denials(&self, trust: &mut LocalTrust) -> Result<(), Error> {
        if trust.namespace_id() != self.namespace {
            return Err(Error::Selection);
        }
        let mut query = self
            .db
            .prepare("SELECT signer FROM compromises WHERE ns=?")?;
        for key in query.query_map([&self.namespace], |r| r.get(0))? {
            trust.compromise(Fingerprint(key?));
        }
        Ok(())
    }
    pub fn report(&self, key: Fingerprint) -> Result<Report, Error> {
        let mut query=self.db.prepare("SELECT id,epoch,revision,resource,digest,device,applied,pending,withdrawn FROM impacts
          WHERE ns=? AND id IN (SELECT item FROM approvals WHERE signer=?) ORDER BY epoch,revision,id")?;
        let records = query
            .query_map(params![self.namespace, key.0], |r| {
                Ok(Impact {
                    id: r.get(0)?,
                    epoch: r.get(1)?,
                    revision: u64::try_from(r.get::<_, i64>(2)?)
                        .map_err(|_| rusqlite::Error::InvalidQuery)?,
                    subject: Subject {
                        resource: r.get(3)?,
                        digest: r.get(4)?,
                        device: r.get(5)?,
                    },
                    applied: r.get(6)?,
                    pending_review: r.get(7)?,
                    withdrawn: r.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let complete = self
            .db
            .query_row(
                "SELECT complete FROM review_coverage WHERE ns=?",
                [&self.namespace],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(false);
        Ok(Report { records, complete })
    }

    /// Bind every action to the operator's exact preview. Any stale member
    /// rolls back the entire batch. Device compromise denials are independent.
    pub fn review(
        &mut self,
        trust: &LocalTrust,
        items: &[&Impact],
        decision: Decision,
    ) -> Result<(), Error> {
        if items.is_empty() || trust.namespace_id() != self.namespace {
            return Err(Error::Selection);
        }
        let tx = self.db.transaction()?;
        for item in items {
            if !item.pending_review {
                return Err(Error::Selection);
            }
            let subject = &item.subject;
            let (action, key, checkpoint) = match decision {
                Decision::Keep if item.applied => ("keep", None, None),
                Decision::Keep => return Err(Error::Selection),
                Decision::Withdraw => ("withdraw", None, None),
                Decision::Reapprove { signer, head } => {
                    if trust.suspended()
                        || trust.head().map(|h| h.digest) != Some(head)
                        || compromised(&tx, &self.namespace, signer)?
                        || !trust.permits(signer, subject.operation())
                    {
                        return Err(Error::Authority);
                    }
                    ("approve", Some(signer.0), Some(head))
                }
            };
            if tx.execute("UPDATE impacts SET pending=0,withdrawn=? WHERE ns=? AND id=? AND epoch=? AND revision=? AND resource=? AND digest=? AND device IS ? AND applied=? AND pending=1 AND withdrawn=0",
              params![action=="withdraw",self.namespace,item.id,item.epoch,i64::try_from(item.revision).map_err(|_|Error::Selection)?,subject.resource,subject.digest,subject.device,item.applied])?!=1{return Err(Error::Selection)}
            tx.execute("UPDATE approvals SET current=0 WHERE item=?", [item.id])?;
            if let Some(k) = key {
                tx.execute(
                    "INSERT INTO approvals VALUES(?,?,?,1)",
                    params![item.id, k, checkpoint],
                )?;
            }
            tx.execute(
                "INSERT INTO review_log VALUES(?,?,?,?)",
                params![item.id, action, key, checkpoint],
            )?;
        }
        tx.commit()?;
        Ok(())
    }
}

fn compromised(db: &Connection, ns: &str, key: Fingerprint) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM compromises WHERE ns=? AND signer=?)",
        params![ns, key.0],
        |r| r.get(0),
    )?)
}
