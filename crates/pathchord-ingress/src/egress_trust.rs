//! Durable local Egress eligibility, independent of the configuration graph.
//! The complete descriptor stays available even if neither pin is eligible.
use super::{
    AdmittedSession, DataPlaneError, EgressConfig, IngressDataPlane, RuntimeNodeState, decode_key,
};
use pathchord_peer_trust::{Action, Approved, Role};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use tokio::sync::{Mutex, watch};

type Fingerprint = [u8; 32];
const LOCAL: &str = "Local";
const FOREVER: u64 = u64::MAX;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum EgressTrustError {
    #[error("Egress trust store unavailable or inconsistent")]
    Store,
    #[error("Egress trust generation changed")]
    Stale,
    #[error("Egress trust change does not match the expected identity and target")]
    Identity,
    #[error("Egress fingerprint permanently revoked")]
    Revoked,
    #[error("Egress trust change requires approved continuity or replacement")]
    Conflict,
}
use EgressTrustError as Error;
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Store
    }
}
type Result<T> = std::result::Result<T, Error>;

pub enum EgressTrustChange<'a> {
    Directory(&'a Approved),
    /// Persist even when the corresponding configuration cannot yet activate.
    Generated(&'a BTreeSet<String>),
    RemoveSource {
        peer: &'a str,
        key: Fingerprint,
        source: &'a str,
    },
    Detach(&'a str),
    /// An explicit local fingerprint confirmation. Materializing or
    /// localizing a descriptor must never generate this operation.
    EnrollLocal {
        peer: &'a str,
        key: Fingerprint,
    },
    DisablePeer {
        peer: &'a str,
        disabled: bool,
    },
    Disable {
        peer: &'a str,
        key: Fingerprint,
        disabled: bool,
    },
    RevokeKey {
        peer: &'a str,
        key: Fingerprint,
    },
    Revoke {
        peer: &'a str,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressTrustOutcome {
    pub generation: u64,
    pub closed: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Grant {
    peer: String,
    key: Fingerprint,
    source: String,
    epoch: String,
    revision: u64,
    active: bool,
    expires: Option<u64>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    generation: u64,
    target: String,
    generated: BTreeSet<String>,
    configured: BTreeMap<String, Vec<Fingerprint>>,
    grants: Vec<Grant>,
    disabled: BTreeSet<(String, Fingerprint)>,
    disabled_peers: BTreeSet<String>,
    manual: BTreeSet<(String, Fingerprint)>,
    removed_local: BTreeSet<(String, Fingerprint)>,
    denied: BTreeSet<(String, Fingerprint)>,
    permanent: BTreeSet<Fingerprint>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(FOREVER, |d| u64::try_from(d.as_millis()).unwrap_or(FOREVER))
}

impl State {
    fn configured(&self, peer: &str, key: Fingerprint) -> bool {
        self.configured
            .get(peer)
            .is_some_and(|keys| keys.contains(&key))
    }
    fn until(&self, peer: &str, key: Fingerprint) -> Option<u64> {
        let identity = (peer.to_owned(), key);
        if !self.configured(peer, key)
            || self.permanent.contains(&key)
            || self.disabled_peers.contains(peer)
            || self.disabled.contains(&identity)
        {
            return None;
        }
        if self.manual.contains(&identity)
            || (!self.generated.contains(peer) && !self.removed_local.contains(&identity))
        {
            return Some(FOREVER);
        }
        let now = now_ms();
        self.grants
            .iter()
            .filter(|g| {
                g.peer == peer
                    && g.key == key
                    && g.active
                    && !self.denied.contains(&(g.source.clone(), key))
            })
            .map(|g| g.expires.unwrap_or(FOREVER))
            .filter(|expiry| *expiry > now)
            .max()
    }
    fn revoke(&mut self, key: Fingerprint, source: Option<&str>) {
        if let Some(s) = source {
            self.denied.insert((s.into(), key));
        } else {
            self.permanent.insert(key);
        }
        for grant in &mut self.grants {
            if grant.key == key && source.is_none_or(|s| s == grant.source) {
                grant.active = false
            }
        }
    }
    fn directory(&mut self, approval: &Approved) -> Result<()> {
        let peer = approval.peer();
        let key = approval.fingerprint();
        let source = approval.source();
        if approval.target() != self.target || approval.role() != Role::Egress {
            return Err(Error::Identity);
        }
        // Compromise is fingerprint-scoped, even if the descriptor moved,
        // disappeared, became dirty, or has not yet been materialized.
        if let Action::Compromise { global } = approval.action() {
            self.revoke(key, (!global).then_some(source));
            return Ok(());
        }
        if self.permanent.contains(&key) || self.denied.contains(&(source.into(), key)) {
            return Err(Error::Revoked);
        }
        if !self.configured(peer, key) && approval.action() != Action::Remove {
            return Err(Error::Identity);
        }
        if self.grants.iter().any(|g| {
            g.peer == peer
                && g.source == source
                && g.key == key
                && (g.epoch != approval.epoch() || g.revision >= approval.revision())
        }) {
            return Err(Error::Stale);
        }
        match approval.action() {
            Action::Rotate { prior } => {
                if self.until(peer, prior).is_none()
                    || self.denied.contains(&(source.into(), prior))
                    || self.configured[peer].first() != Some(&prior)
                {
                    return Err(Error::Conflict);
                }
            }
            Action::Replace { prior } => {
                if !self.configured(peer, prior)
                    && !self.grants.iter().any(|g| g.peer == peer && g.key == prior)
                {
                    return Err(Error::Identity);
                }
                for grant in &mut self.grants {
                    if grant.peer == peer && grant.source == source && grant.key == prior {
                        if grant.epoch != approval.epoch() || grant.revision >= approval.revision()
                        {
                            return Err(Error::Stale);
                        }
                        grant.active = false;
                        grant.revision = approval.revision();
                    }
                }
            }
            Action::Add => {
                // A changed descriptor cannot silently replace a previously
                // enrolled identity. A second source can confirm the same key.
                if !self.grants.iter().any(|g| g.peer == peer && g.key == key)
                    && self
                        .grants
                        .iter()
                        .any(|g| g.peer == peer && g.active && g.key != key)
                {
                    return Err(Error::Conflict);
                }
            }
            Action::Remove => (),
            Action::Compromise { .. } => unreachable!(),
        }
        self.grants
            .retain(|g| !(g.peer == peer && g.key == key && g.source == source));
        self.grants.push(Grant {
            peer: peer.into(),
            key,
            source: source.into(),
            epoch: approval.epoch().into(),
            revision: approval.revision(),
            active: approval.action() != Action::Remove,
            expires: approval.expires_at_ms(),
        });
        Ok(())
    }

    fn apply(&mut self, change: EgressTrustChange<'_>) -> Result<(String, String)> {
        use EgressTrustChange::*;
        let result = match change {
            Directory(entry) => {
                self.directory(entry)?;
                (
                    entry.source().into(),
                    format!("directory:{:?}", entry.action()),
                )
            }
            Generated(ids) => {
                self.generated.extend(ids.iter().cloned());
                (LOCAL.into(), "generated".into())
            }
            RemoveSource { peer, key, source } => {
                if source == LOCAL && self.configured(peer, key) {
                    self.manual.remove(&(peer.into(), key));
                    self.removed_local.insert((peer.into(), key));
                } else {
                    self.grants
                        .iter_mut()
                        .find(|g| g.source == source && g.peer == peer && g.key == key)
                        .ok_or(Error::Identity)?
                        .active = false;
                }
                (source.into(), "remove-source".into())
            }
            Detach(source) => {
                if source == LOCAL {
                    return Err(Error::Identity);
                }
                for grant in &mut self.grants {
                    if grant.source == source {
                        grant.active = false
                    }
                }
                (source.into(), "detach".into())
            }
            EnrollLocal { peer, key } => {
                if !self.configured(peer, key) {
                    return Err(Error::Identity);
                }
                if self.permanent.contains(&key) {
                    return Err(Error::Revoked);
                }
                self.manual.insert((peer.into(), key));
                self.removed_local.remove(&(peer.into(), key));
                (LOCAL.into(), "enroll".into())
            }
            DisablePeer { peer, disabled } => {
                if !self.configured.contains_key(peer) {
                    return Err(Error::Identity);
                }
                if disabled {
                    self.disabled_peers.insert(peer.into());
                } else {
                    self.disabled_peers.remove(peer);
                }
                (
                    LOCAL.into(),
                    if disabled {
                        "disable-peer"
                    } else {
                        "enable-peer"
                    }
                    .into(),
                )
            }
            Disable {
                peer,
                key,
                disabled,
            } => {
                if !self.configured(peer, key) {
                    return Err(Error::Identity);
                }
                let tuple = (peer.into(), key);
                if disabled {
                    self.disabled.insert(tuple);
                } else {
                    self.disabled.remove(&tuple);
                }
                (
                    LOCAL.into(),
                    if disabled { "disable" } else { "enable" }.into(),
                )
            }
            RevokeKey { peer, key } => {
                if !self.configured(peer, key)
                    && !self.grants.iter().any(|g| g.peer == peer && g.key == key)
                {
                    return Err(Error::Identity);
                }
                self.revoke(key, None);
                (LOCAL.into(), "revoke-key".into())
            }
            Revoke { peer } => {
                let mut keys = self.configured.get(peer).cloned().unwrap_or_default();
                keys.extend(
                    self.manual
                        .iter()
                        .filter(|(name, _)| name == peer)
                        .map(|(_, key)| *key),
                );
                keys.extend(
                    self.grants
                        .iter()
                        .filter(|g| g.peer == peer && g.active)
                        .map(|g| g.key),
                );
                if keys.is_empty() {
                    return Err(Error::Identity);
                }
                for key in keys {
                    self.revoke(key, None);
                }
                (LOCAL.into(), "revoke".into())
            }
        };
        Ok(result)
    }
}

pub(super) struct Store {
    db: std::sync::Mutex<Connection>,
    state: watch::Sender<Arc<State>>,
    writes: Mutex<()>,
}
impl Store {
    fn open(path: &Path, plane: &IngressDataPlane, generated: &BTreeSet<String>) -> Result<Self> {
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let fresh = match options.open(path) {
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => false,
            Err(_) => return Err(Error::Store),
        };
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        let tx = db.transaction()?;
        let mut state = if fresh {
            tx.execute_batch("CREATE TABLE trust(id INTEGER PRIMARY KEY CHECK(id=1),generation INTEGER NOT NULL,body BLOB NOT NULL,checksum BLOB NOT NULL);
            CREATE TABLE audit(generation INTEGER PRIMARY KEY,source TEXT NOT NULL,operation TEXT NOT NULL);
            INSERT INTO trust VALUES(1,0,X'',X'');")?;
            State {
                target: plane.ingress_id.clone(),
                ..State::default()
            }
        } else {
            let (generation, bytes, sum): (i64, Vec<u8>, Vec<u8>) = tx.query_row(
                "SELECT generation,body,checksum FROM trust WHERE id=1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            if Sha256::digest(&bytes).as_slice() != sum {
                return Err(Error::Store);
            }
            let saved: State = serde_json::from_slice(&bytes).map_err(|_| Error::Store)?;
            if i64::try_from(saved.generation).ok() != Some(generation)
                || saved.target != plane.ingress_id
            {
                return Err(Error::Store);
            }
            saved
        };
        let mut pins = BTreeMap::new();
        for config in plane.egresses.values() {
            pins.insert(
                config.id.as_str().to_owned(),
                configured_pins(config).map_err(|_| Error::Identity)?,
            );
        }
        if fresh || pins != state.configured || !generated.is_subset(&state.generated) {
            state.configured = pins;
            state.generated.extend(generated.iter().cloned());
            Self::persist(&tx, &mut state, LOCAL, "load")?;
        }
        tx.commit()?;
        Ok(Self {
            db: std::sync::Mutex::new(db),
            state: watch::channel(Arc::new(state)).0,
            writes: Mutex::new(()),
        })
    }
    fn persist(
        tx: &rusqlite::Transaction<'_>,
        state: &mut State,
        source: &str,
        operation: &str,
    ) -> Result<()> {
        let before = i64::try_from(state.generation).map_err(|_| Error::Store)?;
        let generation = before.checked_add(1).ok_or(Error::Store)?;
        state.generation = generation as u64;
        let bytes = serde_json::to_vec(&state).map_err(|_| Error::Store)?;
        if tx.execute(
            "UPDATE trust SET generation=?,body=?,checksum=? WHERE id=1 AND generation=?",
            params![generation, bytes, Sha256::digest(&bytes).as_slice(), before],
        )? != 1
        {
            return Err(Error::Stale);
        }
        tx.execute(
            "INSERT INTO audit VALUES(?,?,?)",
            params![generation, source, operation],
        )?;
        Ok(())
    }
    fn commit(&self, expected: u64, change: EgressTrustChange<'_>) -> Result<u64> {
        let mut db = self.db.lock().map_err(|_| Error::Store)?;
        let mut state = self.state.borrow().as_ref().clone();
        if state.generation != expected {
            return Err(Error::Stale);
        }
        let (source, operation) = state.apply(change)?;
        let tx = db.transaction()?;
        Self::persist(&tx, &mut state, &source, &operation)?;
        tx.commit()?;
        let generation = state.generation;
        self.state.send_replace(Arc::new(state));
        Ok(generation)
    }
}
fn configured_pins(config: &EgressConfig) -> std::result::Result<Vec<Fingerprint>, DataPlaneError> {
    let mut pins = vec![decode_key(&config.public_key)?];
    if let Some(key) = &config.next_public_key {
        pins.push(decode_key(key)?)
    }
    Ok(pins)
}

/// A watcher lives exactly as long as the Session's TLS context. Revocation
/// wakes it even when a control caller disappears after durable commit.
pub(super) struct Watch(tokio::task::JoinHandle<()>);
impl Drop for Watch {
    fn drop(&mut self) {
        self.0.abort()
    }
}

async fn withdrawn(mut changes: watch::Receiver<Arc<State>>, peer: &str, keys: &[Fingerprint]) {
    loop {
        let Some(end) = ({
            let state = changes.borrow_and_update();
            keys.iter()
                .map(|key| state.until(peer, *key))
                .min()
                .flatten()
        }) else {
            return;
        };
        let wait = Duration::from_millis(end.saturating_sub(now_ms()).min(60_000));
        tokio::select! {
            value=changes.changed()=>if value.is_err(){return},
            _=tokio::time::sleep(wait),if end!=FOREVER=>(),
        }
    }
}
impl IngressDataPlane {
    /// Use before publishing the plane. Include all IDs whose origin is
    /// generated or uncertain, including localized descriptors. Previously
    /// seen sync IDs retain their provenance when the workspace disappears.
    pub fn with_egress_trust(
        mut self,
        path: &Path,
        generated: &BTreeSet<String>,
    ) -> std::result::Result<Self, DataPlaneError> {
        if self.egress_trust.is_some()
            || self.sessions.values().any(|s| {
                s.session_attempts
                    .load(std::sync::atomic::Ordering::Relaxed)
                    != 0
            })
        {
            return Err(Error::Conflict.into());
        }
        self.egress_trust = Some(Store::open(path, &self, generated)?);
        Ok(self)
    }
    pub fn has_source_grants(&self, source: &str) -> bool {
        self.egress_trust.as_ref().is_some_and(|store| {
            store
                .state
                .borrow()
                .grants
                .iter()
                .any(|g| g.source == source && g.active)
        })
    }
    pub fn egress_trust_generation(&self) -> Option<u64> {
        self.egress_trust
            .as_ref()
            .map(|store| store.state.borrow().generation)
    }
    pub(super) fn egress_authorized(&self, peer: &str, key: Fingerprint) -> bool {
        self.egress_trust
            .as_ref()
            .is_none_or(|store| store.state.borrow().until(peer, key).is_some())
    }
    pub(super) fn eligible_pins(
        &self,
        config: &EgressConfig,
    ) -> std::result::Result<Vec<Fingerprint>, DataPlaneError> {
        let mut pins = configured_pins(config)?;
        pins.retain(|k| self.egress_authorized(config.id.as_str(), *k));
        Ok(pins)
    }
    pub fn eligible_egress_keys(&self, peer: &str) -> Result<Vec<Fingerprint>> {
        let config = self
            .egresses
            .values()
            .find(|e| e.id.as_str() == peer)
            .ok_or(Error::Identity)?;
        self.eligible_pins(config).map_err(|_| Error::Identity)
    }
    pub(super) async fn wait_egress_withdrawal(&self, peer: &str, pins: &[Fingerprint]) {
        if let Some(store) = &self.egress_trust {
            withdrawn(store.state.subscribe(), peer, pins).await
        } else {
            std::future::pending().await
        }
    }
    pub(super) fn watch_egress(
        &self,
        peer: &str,
        key: Fingerprint,
        handle: &Arc<super::IngressSessionHandle>,
        tickets: &Arc<super::ClientTicketStore>,
    ) -> Option<Watch> {
        let changes = self.egress_trust.as_ref()?.state.subscribe();
        let peer = peer.to_owned();
        let handle = Arc::downgrade(handle);
        let tickets = Arc::downgrade(tickets);
        Some(Watch(tokio::spawn(async move {
            withdrawn(changes, &peer, &[key]).await;
            if let Some(tickets) = tickets.upgrade() {
                tickets.retire()
            }
            if let Some(handle) = handle.upgrade() {
                handle.reject_recovery(true).await
            }
        })))
    }

    /// Local mutation and cleanup share a writer gate, independent of the
    /// network dial gate. A stalled bootstrap cannot delay a denial.
    pub async fn update_egress_trust(
        &self,
        expected: u64,
        change: EgressTrustChange<'_>,
    ) -> Result<EgressTrustOutcome> {
        let store = self.egress_trust.as_ref().ok_or(Error::Store)?;
        let _writer = store.writes.lock().await;
        let before = store.state.borrow().clone();
        let generation = store.commit(expected, change)?;
        let mut closed = Vec::new();
        for (id, slot) in &self.sessions {
            let retired = {
                let mut owner = slot.session.lock().await;
                if owner.as_ref().is_some_and(|s: &AdmittedSession| {
                    !self.egress_authorized(id.as_str(), s.fingerprint)
                }) {
                    slot.retire(&mut owner)
                } else {
                    None
                }
            };
            if let Some(s) = retired {
                s.tls.tickets.retire();
                s.handle.reject_recovery(true).await;
                self.admission_changes.mark(id);
                self.mark_egress(id, RuntimeNodeState::Down, 0).await;
                closed.push(id.as_str().to_owned());
            }
            if before.configured.get(id.as_str()).is_some_and(|pins| {
                pins.iter().any(|key| {
                    before.until(id.as_str(), *key).is_none()
                        && self.egress_authorized(id.as_str(), *key)
                })
            }) {
                slot.reset_baseline_retry().await;
            }
        }
        Ok(EgressTrustOutcome { generation, closed })
    }
}

#[cfg(test)]
#[path = "egress_trust_tests.rs"]
mod tests;
