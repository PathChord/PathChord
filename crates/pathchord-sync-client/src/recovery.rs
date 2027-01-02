//! Destination review is local, independent of remote archive consent and
//! signing authority. A different origin never inherits a credential or an
//! upload permission. All mutators participate in the caller's transaction.
use crate::{
    outbox::Outbox,
    ownership::{Catalog, Pair},
    source::{Settings, Source},
};
use pathchord_sync_protocol::{
    jcs::canonicalize,
    offline::{Status, Version},
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use thiserror::Error;

pub mod archive;
pub mod backup;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Error {
    #[error("local recovery evidence is unavailable or inconsistent")]
    Recovery,
    #[error("origin, network route, scope or credential changed")]
    Destination,
    #[error("local review required")]
    Review,
    #[error("Namespace frozen")]
    Frozen,
    #[error("complete retained archive required")]
    Archive,
    #[error("trusted history is missing or conflicting")]
    History,
}
pub type Result<T> = std::result::Result<T, Error>;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Error::Recovery
    }
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Error::Recovery
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer {
    Probe,
    Baseline,
    Receipt,
    Refresh,
    Payload,
    AutoCommit,
    AutoPush,
    AutoSign,
}

#[derive(Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    pub confirm_origin: bool,
    pub confirm_route: bool,
    pub confirm_credentials: bool,
    pub auto_commit: bool,
    pub auto_push: bool,
    pub auto_sign: bool,
    pub sensitive: BTreeSet<String>,
}

fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}
fn hash(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}
pub(crate) fn commitment(value: &Value) -> Result<[u8; 32]> {
    Ok(hash(&canonicalize(value).map_err(|_| Error::Archive)?))
}

fn present(db: &Connection, table: &str) -> Result<bool> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?)",
        [table],
        |r| r.get(0),
    )?)
}

fn init(db: &Connection) -> Result<()> {
    db.execute_batch(
        "CREATE TABLE IF NOT EXISTS sync_destinations(
        ns TEXT PRIMARY KEY, epoch TEXT NOT NULL, origin TEXT NOT NULL, route BLOB NOT NULL, credential BLOB NOT NULL,
        state TEXT NOT NULL CHECK(state IN ('active','review','reconcile','recovery','frozen')),
        consent BLOB, generation INTEGER NOT NULL, floor INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS sync_reprojection(
        ns TEXT NOT NULL, epoch TEXT NOT NULL, id TEXT NOT NULL, digest BLOB NOT NULL, PRIMARY KEY(ns,epoch,id));
        CREATE TABLE IF NOT EXISTS sync_retired_origins(
        ns TEXT NOT NULL, credential BLOB NOT NULL, PRIMARY KEY(ns,credential));
        CREATE TABLE IF NOT EXISTS sync_salvage(
        ns TEXT NOT NULL,resource TEXT NOT NULL,previous TEXT NOT NULL,old_resource TEXT,confirmed INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(ns,resource));")?;
    Ok(())
}
/// Use a savepoint because the role may already have an open transaction.
fn atomic<T>(db: &Connection, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let nested = !db.is_autocommit();
    if nested {
        db.execute_batch("SAVEPOINT sync_destination")?;
    } else {
        db.execute_batch("BEGIN IMMEDIATE")?;
    }
    let result = f();
    let commit = if nested {
        "RELEASE sync_destination"
    } else {
        "COMMIT"
    };
    let rollback = if nested {
        "ROLLBACK TO sync_destination; RELEASE sync_destination"
    } else {
        "ROLLBACK"
    };
    match result {
        Ok(v) => {
            if db.execute_batch(commit).is_err() {
                let _ = db.execute_batch(rollback);
                return Err(Error::Recovery);
            }
            Ok(v)
        }
        Err(err) => {
            db.execute_batch(rollback)?;
            Err(err)
        }
    }
}
fn endpoint(settings: &Settings) -> Result<(String, [u8; 32])> {
    let source = Source::new(settings.clone()).map_err(|_| Error::Destination)?;
    let settings = source.settings();
    Ok((
        settings.origin.clone(),
        hash(&serde_json::to_vec(&settings.route).map_err(|_| Error::Destination)?),
    ))
}
fn credential(token: &str) -> Result<[u8; 32]> {
    if !(43..=128).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(Error::Destination);
    }
    Ok(Sha256::new()
        .chain_update(b"pathchord-destination-token-v1\0")
        .chain_update(token)
        .finalize()
        .into())
}

/// Initial explicit enrollment only. Never upsert across a migration or
/// recover an unrecognized destination from a remote offer.
pub fn bind(db: &Connection, settings: &Settings, epoch: &str, token: &str) -> Result<()> {
    if !uuid(epoch) {
        return Err(Error::Destination);
    }
    let (origin, route) = endpoint(settings)?;
    let digest = credential(token)?;
    init(db)?;
    if db.execute("INSERT OR IGNORE INTO sync_destinations(ns,epoch,origin,route,credential,state,generation) VALUES(?,?,?,?,?,'active',1)",params![settings.namespace_id,epoch,origin,route,digest])?!=1{return Err(Error::Destination)}
    Ok(())
}

struct Destination {
    state: String,
    consent: Option<Consent>,
    generation: i64,
    floor: i64,
}
fn destination(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
) -> Result<Destination> {
    let (origin, route) = endpoint(settings)?;
    let digest = credential(token)?;
    let (state,consent,generation,floor):(String,Option<Vec<u8>>,i64,i64)=db.query_row(
        "SELECT state,consent,generation,floor FROM sync_destinations WHERE ns=? AND epoch=? AND origin=? AND route=? AND credential=?",
        params![settings.namespace_id,epoch,origin,route,digest],
        |r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).optional()?.ok_or(Error::Destination)?;
    Ok(Destination {
        state,
        consent: consent
            .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| Error::Recovery))
            .transpose()?,
        generation,
        floor,
    })
}
pub fn authorize(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
    transfer: Transfer,
) -> Result<()> {
    let dest = destination(db, settings, epoch, token)?;
    if matches!(
        transfer,
        Transfer::Probe | Transfer::Baseline | Transfer::Receipt
    ) {
        return Ok(());
    }
    match dest.state.as_str() {
        "frozen" => return Err(Error::Frozen),
        "active" => (),
        "reconcile" if transfer == Transfer::Refresh => return Ok(()),
        _ => return Err(Error::Review),
    }
    if let Some(c) = dest.consent {
        let allowed = match transfer {
            Transfer::AutoCommit => c.auto_commit,
            Transfer::AutoSign => c.auto_sign,
            Transfer::AutoPush => c.auto_push,
            _ => true,
        };
        if !allowed {
            return Err(Error::Review);
        }
    }
    Ok(())
}

pub fn needs_reconcile(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
) -> Result<bool> {
    Ok(destination(db, settings, epoch, token)?.state == "reconcile")
}

pub fn consent(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
) -> Result<Option<Consent>> {
    authorize(db, settings, epoch, token, Transfer::Payload)?;
    Ok(destination(db, settings, epoch, token)?.consent)
}

pub fn freeze(db: &Connection, namespace: &str, epoch: &str) -> Result<()> {
    if db.execute("UPDATE sync_destinations SET state='frozen',generation=generation+1 WHERE ns=? AND epoch=? AND state!='frozen'",params![namespace,epoch])?==0 && !db.query_row("SELECT EXISTS(SELECT 1 FROM sync_destinations WHERE ns=? AND epoch=? AND state='frozen')",params![namespace,epoch],|r|r.get::<_,bool>(0))?{
        return Err(Error::Destination)
    }
    Ok(())
}

fn capture_pending(db: &Connection, ns: &str, epoch: &str) -> Result<u64> {
    if !present(db, "sync_outbox")?
        || !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_outbox WHERE namespace=? AND epoch=?)",
            params![ns, epoch],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(0);
    }
    let outbox = Outbox::open(db, ns, epoch).map_err(|_| Error::Recovery)?;
    for id in outbox.queue().ids() {
        if matches!(
            outbox.queue().status(id),
            Some(Status::Published | Status::Cancelled)
        ) {
            continue;
        }
        let digest = commitment(outbox.queue().commit(id).ok_or(Error::Recovery)?)?;
        db.execute(
            "INSERT OR REPLACE INTO sync_reprojection VALUES(?,?,?,?)",
            params![ns, epoch, id, digest],
        )?;
    }
    Ok(outbox.queue().head().revision)
}

/// Caller reviewed the proposed HTTPS endpoint and routing for connectivity
/// only. A later review must independently authorize payloads and automation.
pub fn begin_migration(
    db: &Connection,
    previous: &Settings,
    next: &Settings,
    epoch: &str,
    new_token: &str,
) -> Result<()> {
    if previous.namespace_id != next.namespace_id || !uuid(epoch) {
        return Err(Error::Destination);
    }
    let ns = &previous.namespace_id;
    let (origin, route) = endpoint(previous)?;
    let (proposed, network) = endpoint(next)?;
    let fresh = credential(new_token)?;
    atomic(db, || {
        let (prior,floor):([u8;32],i64)=db.query_row(
            "SELECT credential,floor FROM sync_destinations WHERE ns=? AND origin=? AND route=? AND epoch=? AND state='active'",
            params![ns,origin,route,epoch],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(Error::Destination)?;
        if prior == fresh
            || db.query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_retired_origins WHERE ns=? AND credential=?)",
                params![ns, fresh],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Err(Error::Destination);
        }
        let floor =
            floor.max(i64::try_from(capture_pending(db, ns, epoch)?).map_err(|_| Error::History)?);
        db.execute(
            "INSERT INTO sync_retired_origins VALUES(?,?)",
            params![ns, prior],
        )?;
        if origin != proposed && present(db, "peer_policy")? {
            // Only a confirmed migration of the same UUID preserves peer
            // decisions. Never reuse stale settings from an old destination.
            db.execute(
                "DELETE FROM peer_policy WHERE ns=? AND origin=?",
                params![ns, proposed],
            )?;
            db.execute(
                "UPDATE peer_policy SET origin=? WHERE ns=? AND origin=?",
                params![proposed, ns, origin],
            )?;
        }
        db.execute("UPDATE sync_destinations SET origin=?,route=?,credential=?,state='review',consent=NULL,generation=generation+1,floor=? WHERE ns=?",params![proposed,network,fresh,floor,ns])?;
        Ok(())
    })
}
pub fn review(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
    consent: &Consent,
) -> Result<()> {
    if !(consent.confirm_origin && consent.confirm_route && consent.confirm_credentials) {
        return Err(Error::Review);
    }
    let d = destination(db, settings, epoch, token)?;
    let bytes = serde_json::to_vec(consent).map_err(|_| Error::Review)?;
    if db.execute("UPDATE sync_destinations SET state='reconcile',consent=?,generation=generation+1 WHERE ns=? AND generation=? AND state='review'",params![bytes,settings.namespace_id,d.generation])?!=1{return Err(Error::Review)}
    Ok(())
}
/// Pass the verified current head after grant refresh and denial coverage.
pub fn reconcile(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
    head: &Version,
    revocations_current: bool,
) -> Result<()> {
    let d = destination(db, settings, epoch, token)?;
    if !revocations_current
        || head.namespace_id != settings.namespace_id
        || head.epoch != epoch
        || head.revision >= 1 << 53
        || head.revision < d.floor as u64
    {
        return Err(Error::History);
    }
    if db.execute("UPDATE sync_destinations SET state='active',generation=generation+1,floor=? WHERE ns=? AND generation=? AND state='reconcile' AND consent IS NOT NULL",params![head.revision as i64,settings.namespace_id,d.generation])?!=1{return Err(Error::Review)}
    Ok(())
}

/// The committed bytes cannot themselves establish consent. The callback
/// must rebuild the exact draft from its current local source and bindings.
pub fn release_queued(
    db: &Connection,
    settings: &Settings,
    epoch: &str,
    token: &str,
    id: &str,
    reproject: impl FnOnce(&Consent) -> Result<Value>,
) -> Result<()> {
    let ns = &settings.namespace_id;
    let approvals = consent(db, settings, epoch, token)?.ok_or(Error::Review)?;
    let generation = destination(db, settings, epoch, token)?.generation;
    let draft = reproject(&approvals)?;
    atomic(db, || {
        if destination(db, settings, epoch, token)?.generation != generation {
            return Err(Error::Review);
        }
        let outbox = Outbox::open(db, ns, epoch).map_err(|_| Error::Recovery)?;
        if outbox.lookup(id).is_some()
            || outbox.queue().status(id) != Some(Status::Ready)
            || outbox.queue().commit(id) != Some(&draft)
        {
            return Err(Error::Review);
        }
        let digest = commitment(&draft)?;
        if db.execute(
            "DELETE FROM sync_reprojection WHERE ns=? AND epoch=? AND id=? AND digest=?",
            params![ns, epoch, id, digest],
        )? != 1
        {
            return Err(Error::Review);
        }
        check_queue(db, outbox.queue().head(), &draft)?;
        Ok(())
    })
}

/// Check every send including retries on outboxes bound to a host. The
/// generation is rechecked inside the SQL transaction after reconciliation.
pub(crate) fn check_queue(db: &Connection, base: &Version, draft: &Value) -> Result<Option<i64>> {
    if !present(db, "sync_destinations")? {
        return Ok(None);
    }
    let ns = &base.namespace_id;
    let epoch = &base.epoch;
    let (state, generation, consent): (String, i64, Option<Vec<u8>>) = db
        .query_row(
            "SELECT state,generation,consent FROM sync_destinations WHERE ns=? AND epoch=?",
            params![ns, epoch],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?
        .ok_or(Error::Destination)?;
    if state != "active" {
        return Err(Error::Review);
    }
    let id = draft["commitId"].as_str().ok_or(Error::Review)?;
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_reprojection WHERE ns=? AND epoch=? AND id=?)",
        params![ns, epoch, id],
        |r| r.get::<_, bool>(0),
    )? {
        return Err(Error::Review);
    }
    let consent: Option<Consent> = consent
        .map(|c| serde_json::from_slice(&c).map_err(|_| Error::Review))
        .transpose()?;
    for member in draft["changes"].as_array().ok_or(Error::Review)? {
        let id = member["resourceId"].as_str().ok_or(Error::Review)?;
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_salvage WHERE ns=? AND resource=? AND confirmed=0)",
            params![ns, id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Review);
        }
        if let Some(c) = &consent {
            let content = &member["content"];
            let sub =
                member["kind"] == "Subscription" || content["resource"]["kind"] == "Subscription";
            if sub && !c.sensitive.contains("subscription")
                || !sub
                    && content.get("credentials").is_some()
                    && !c.sensitive.contains("proxy_credentials")
            {
                return Err(Error::Review);
            }
        }
    }
    Ok(Some(generation))
}

/// Stage a manually identified candidate under a replacement Namespace.
/// Presence of the old data does not imply a new link or queue redirection.
pub fn stage_salvage(db: &Connection, previous: &str, new: &Pair) -> Result<()> {
    if !uuid(&new.resource_id) || new.namespace_id == previous {
        return Err(Error::Destination);
    }
    if db.execute(
        "INSERT INTO sync_salvage(ns,resource,previous)
        SELECT ?,?,? WHERE EXISTS(SELECT 1 FROM sync_destinations WHERE ns=? AND state='frozen')
         AND EXISTS(SELECT 1 FROM sync_destinations WHERE ns=? AND state='active')",
        params![
            new.namespace_id,
            new.resource_id,
            previous,
            previous,
            new.namespace_id
        ],
    )? != 1
    {
        return Err(Error::Review);
    }
    Ok(())
}

/// Require a fresh, explicit device-local mapping. Transfer exclusions only.
/// A new reviewed link is a separate operation and never schedules delivery.
pub fn confirm_mapping(db: &mut Connection, old: &Pair, new: &Pair, reviewed: bool) -> Result<()> {
    if !reviewed || old.namespace_id == new.namespace_id {
        return Err(Error::Review);
    }
    let tx = db.transaction()?;
    if tx.execute("UPDATE sync_salvage SET old_resource=?,confirmed=1 WHERE ns=? AND resource=? AND previous=? AND confirmed=0",
        params![old.resource_id,new.namespace_id,new.resource_id,old.namespace_id])?!=1{return Err(Error::Review)}
    Catalog::copy_exclusion(&tx, old, new).map_err(|_| Error::Recovery)?;
    tx.commit()?;
    Ok(())
}
