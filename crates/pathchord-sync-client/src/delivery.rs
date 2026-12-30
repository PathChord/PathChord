//! Execute a reviewed set of destinations independently. Each step commits
//! locally before network I/O. A delivery error cannot undo another result.
use crate::outbox::{Dispatch, Lookup, Operation, Outbox, Snapshot, Submission};
use pathchord_sync_protocol::offline::Version;
use rusqlite::Connection;
use serde_json::Value;

pub struct Target {
    pub namespace: String,
    pub epoch: String,
    pub commit: String,
    pub operation: Operation,
}

pub enum Reply {
    Receipt(Value),
    /// An authoritative rejection of this exact request, never a timeout,
    /// lookup miss, expired credential, or other uncertain delivery.
    Refused,
    Unknown,
}

pub trait Host {
    /// Reconcile each target using current grants, projections and graph.
    fn reconcile(
        &mut self,
        target: &Target,
        base: &Version,
        commit: &Value,
    ) -> crate::outbox::Result<(Snapshot, Submission)>;
    fn submit(&mut self, request: Dispatch) -> Reply;
    /// No original payload is supplied. Missing evidence stays uncertain.
    fn lookup(&mut self, request: &Lookup) -> Option<Value>;
}
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Outcome {
    Published,
    PendingReview,
    Refused,
    ReceiptOnly,
    Blocked,
}
pub struct Report(pub Vec<(Target, Outcome)>);
impl Report {
    pub fn exit_code(&self) -> u8 {
        u8::from(
            self.0.is_empty()
                || self.0.iter().any(|(_, outcome)| {
                    !matches!(outcome, Outcome::Published | Outcome::PendingReview)
                }),
        )
    }
}

fn deliver(
    db: &mut Connection,
    target: &Target,
    host: &mut impl Host,
) -> crate::outbox::Result<Outcome> {
    let mut outbox = Outbox::open(db, &target.namespace, &target.epoch)?;
    let id = target.commit.as_str();
    let success = match target.operation {
        Operation::Publish => Outcome::Published,
        Operation::Proposal => Outcome::PendingReview,
    };
    if outbox.accepted(id, target.operation).is_some() {
        return Ok(success);
    }
    if let Some(lookup) = outbox.lookup(id).cloned() {
        if let Some(receipt) = host.lookup(&lookup)
            && outbox.acknowledge(db, &lookup, &receipt).is_ok()
            && lookup.operation == target.operation
        {
            return Ok(success);
        }
        return Ok(Outcome::ReceiptOnly);
    }
    let dispatch = outbox.prepare(db, id, |base, commit| {
        let (snapshot, submission) = host.reconcile(target, base, commit)?;
        if !matches!(
            (&submission, target.operation),
            (Submission::Publish { .. }, Operation::Publish)
                | (Submission::Proposal, Operation::Proposal)
        ) {
            return Err(crate::outbox::Error::Denied);
        }
        Ok((snapshot, submission))
    })?;
    let request = dispatch.lookup.clone();
    Ok(match host.submit(dispatch) {
        Reply::Receipt(receipt) if outbox.acknowledge(db, &request, &receipt).is_ok() => success,
        Reply::Refused if outbox.refused(db, &request).is_ok() => Outcome::Refused,
        _ => Outcome::ReceiptOnly,
    })
}
pub fn run(db: &mut Connection, selected: Vec<Target>, host: &mut impl Host) -> Report {
    Report(
        selected
            .into_iter()
            .map(|target| {
                let result = deliver(db, &target, host).unwrap_or(Outcome::Blocked);
                (target, result)
            })
            .collect(),
    )
}

impl std::process::Termination for Report {
    fn report(self) -> std::process::ExitCode {
        std::process::ExitCode::from(self.exit_code())
    }
}

/// Persist an explicit upload choice separately from the preferred read
/// source. The host computes eligible destinations afresh for every request.
/// Bind the exact resource identity, not a reusable name or a Token.
pub fn destinations(
    db: &Connection,
    identity: &crate::ownership::Pair,
    eligible: &std::collections::BTreeSet<String>,
    choice: Option<(&std::collections::BTreeSet<String>, bool)>,
) -> crate::outbox::Result<std::collections::BTreeSet<String>> {
    use crate::outbox::Error;
    use rusqlite::{OptionalExtension, params};
    use std::collections::BTreeSet;
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_upload_choices(
        ns TEXT NOT NULL,resource TEXT NOT NULL,targets TEXT NOT NULL,PRIMARY KEY(ns,resource))",
    )?;
    if eligible.is_empty() || identity.namespace_id.is_empty() || identity.resource_id.is_empty() {
        return Err(Error::Denied);
    }
    let key = params![identity.namespace_id, identity.resource_id];
    let selected = if let Some((targets, remember)) = choice {
        if targets.is_empty() || !targets.is_subset(eligible) {
            return Err(Error::Denied);
        }
        if remember {
            let data = serde_json::to_string(targets).map_err(|_| Error::Store)?;
            db.execute(
                "INSERT OR REPLACE INTO sync_upload_choices VALUES(?,?,?)",
                params![identity.namespace_id, identity.resource_id, data],
            )?;
        }
        targets.clone()
    } else {
        let saved: Option<String> = db
            .query_row(
                "SELECT targets FROM sync_upload_choices WHERE ns=? AND resource=?",
                key,
                |r| r.get(0),
            )
            .optional()?;
        match saved {
            Some(raw) => {
                serde_json::from_str::<BTreeSet<String>>(&raw).map_err(|_| Error::Store)?
            }
            None if eligible.len() == 1 => eligible.clone(),
            _ => return Err(Error::Denied),
        }
    };
    if selected.is_empty() || !selected.is_subset(eligible) {
        return Err(Error::Denied);
    }
    Ok(selected)
}
