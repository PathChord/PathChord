use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use pathchord_core::SessionId;
use rustls::client::{
    ClientSessionStore, Resumption, Tls12ClientSessionValue, Tls13ClientSessionValue,
};
use rustls::pki_types::ServerName;
use rustls::server::StoresServerSessions;
use rustls::{ClientConfig, NamedGroup, ServerConfig};
use tokio::time::Instant;
use zeroize::Zeroizing;

type TicketId = [u8; 32];

pub const MAX_TICKETS_PER_SESSION: usize = 8;
const LIFETIME_SECONDS: u32 = 120;
const REFILL_LEAD: Duration = Duration::from_secs(15);
const REFILL_BACKOFF: Duration = Duration::from_secs(5);

type ClaimSlot = Weak<Mutex<Option<Instant>>>;

/// An attempt owns this guard only through Path admission. TLS connections
/// keep a weak reference so cancellation or failure releases the claim even
/// when a transport remains alive. Claims never retain reusable key material.
#[derive(Clone, Debug, Default)]
pub struct TicketClaim(Arc<Mutex<Option<Instant>>>);

impl TicketClaim {
    pub fn valid(&self) -> bool {
        self.0
            .lock()
            .unwrap()
            .is_some_and(|expiry| Instant::now() < expiry)
    }
}

#[derive(Default)]
struct InFlight(Vec<ClaimSlot>);

impl InFlight {
    fn any(&mut self, now: Instant) -> bool {
        self.0.retain(|slot| {
            slot.upgrade()
                .is_some_and(|guard| guard.lock().unwrap().is_some_and(|expiry| now < expiry))
        });
        !self.0.is_empty()
    }

    fn register(
        &mut self,
        attempt: Option<&ClaimSlot>,
        now: Instant,
        expiry: Instant,
    ) -> Option<()> {
        if let Some(attempt) = attempt {
            self.any(now);
            let guard = attempt.upgrade()?;
            let mut slot = guard.lock().unwrap();
            if slot.is_some() {
                return None;
            }
            *slot = Some(expiry);
            self.0.push(attempt.clone());
        }
        Some(())
    }

    fn invalidate(&mut self) {
        for guard in self.0.drain(..).filter_map(|slot| slot.upgrade()) {
            *guard.lock().unwrap() = None;
        }
    }
}

#[derive(Default)]
struct ClientInventory {
    retired: bool,
    last_refill: Option<Instant>,
    entries: VecDeque<(Instant, Tls13ClientSessionValue)>,
    claims: InFlight,
}

impl ClientInventory {
    fn expire(&mut self, now: Instant) {
        while self
            .entries
            .front()
            .is_some_and(|(expiry, _)| *expiry <= now)
        {
            self.entries.pop_front();
        }
    }
}

/// One Ingress Session, one TLS 1.3 profile and one synthetic server name.
/// Rustls independently checks its own ticket validity and verifier bindings.
#[derive(Default)]
pub struct ClientTicketStore {
    inventory: Arc<Mutex<ClientInventory>>,
    attempt: Option<ClaimSlot>,
}

impl fmt::Debug for ClientTicketStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientTicketStore").finish_non_exhaustive()
    }
}

impl ClientTicketStore {
    pub fn has_ticket(&self) -> bool {
        let mut inventory = self.inventory.lock().unwrap();
        inventory.expire(Instant::now());
        !inventory.entries.is_empty()
    }

    /// Claim a refill request before the last ticket ages out. Call only on
    /// a live Path with negotiated suspension. A lost response is retried
    /// with backoff, independently of failed handshakes or the outage timer.
    pub fn needs_refill(&self) -> bool {
        let mut inventory = self.inventory.lock().unwrap();
        let now = Instant::now();
        inventory.expire(now);
        if inventory.retired
            || inventory
                .entries
                .back()
                .is_some_and(|(expiry, _)| *expiry > now + REFILL_LEAD)
            || inventory
                .last_refill
                .is_some_and(|at| now.duration_since(at) < REFILL_BACKOFF)
        {
            return false;
        }
        inventory.last_refill = Some(now);
        true
    }

    pub fn can_recover(&self) -> bool {
        let mut inventory = self.inventory.lock().unwrap();
        let now = Instant::now();
        inventory.expire(now);
        !inventory.entries.is_empty() || inventory.claims.any(now)
    }

    pub fn retire(&self) {
        let mut inventory = self.inventory.lock().unwrap();
        inventory.retired = true;
        inventory.entries.clear();
        inventory.claims.invalidate();
    }

    pub fn track_join(&self, config: &ClientConfig) -> (ClientConfig, TicketClaim) {
        let mut config = config.clone();
        let claim = TicketClaim::default();
        config.resumption = Resumption::store(Arc::new(Self {
            inventory: Arc::clone(&self.inventory),
            attempt: Some(Arc::downgrade(&claim.0)),
        }));
        (config, claim)
    }
}

impl ClientSessionStore for ClientTicketStore {
    // This profile permits exactly one group and disables TLS 1.2.
    fn set_kx_hint(&self, _: ServerName<'static>, _: NamedGroup) {}
    fn kx_hint(&self, _: &ServerName<'_>) -> Option<NamedGroup> {
        None
    }
    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}
    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }
    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, name: ServerName<'static>, value: Tls13ClientSessionValue) {
        if name.to_str() != "pathchord.invalid" {
            return;
        }
        let mut inventory = self.inventory.lock().unwrap();
        if inventory.retired {
            return;
        }
        let now = Instant::now();
        inventory.expire(now);
        if inventory.entries.len() == MAX_TICKETS_PER_SESSION {
            inventory.entries.pop_front();
        }
        inventory.entries.push_back((
            now + Duration::from_secs(u64::from(LIFETIME_SECONDS)),
            value,
        ));
    }

    fn take_tls13_ticket(&self, name: &ServerName<'_>) -> Option<Tls13ClientSessionValue> {
        if name.to_str() != "pathchord.invalid" {
            return None;
        }
        let mut inventory = self.inventory.lock().unwrap();
        let now = Instant::now();
        inventory.expire(now);
        let (expiry, value) = inventory.entries.pop_back()?;
        inventory
            .claims
            .register(self.attempt.as_ref(), now, expiry)?;
        Some(value)
    }
}

#[derive(Default)]
struct SessionInventory {
    ids: HashSet<TicketId>,
    claims: InFlight,
}

struct Ticket {
    session: SessionId,
    expires: Instant,
    value: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct Inventory {
    tickets: HashMap<TicketId, Ticket>,
    sessions: HashMap<SessionId, SessionInventory>,
    next_expiry: Option<Instant>,
    last_recovery: HashMap<SessionId, Instant>,
}

impl Inventory {
    fn expire(&mut self, now: Instant) {
        if self.next_expiry.is_none_or(|expiry| expiry > now) {
            return;
        }
        let mut next_expiry = None;
        self.tickets.retain(|id, ticket| {
            if ticket.expires <= now {
                self.sessions
                    .get_mut(&ticket.session)
                    .unwrap()
                    .ids
                    .remove(id);
                false
            } else {
                next_expiry = Some(
                    next_expiry.map_or(ticket.expires, |next: Instant| next.min(ticket.expires)),
                );
                true
            }
        });
        self.next_expiry = next_expiry;
    }
}

/// Bounded, process-local TLS ticket storage for committed Egress Sessions.
///
/// The caller opens and retires each Session in lifecycle order. Ticket
/// issuance and consumption are serialized with retirement under one lock.
pub struct SessionTicketStore {
    max_sessions: usize,
    tickets: Arc<Mutex<Inventory>>,
    attempt: Option<ClaimSlot>,
}

impl fmt::Debug for SessionTicketStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionTicketStore")
            .finish_non_exhaustive()
    }
}

impl SessionTicketStore {
    pub fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions,
            tickets: Arc::default(),
            attempt: None,
        }
    }

    pub fn track_join(&self, config: &ServerConfig) -> (Arc<ServerConfig>, TicketClaim) {
        let mut config = config.clone();
        let claim = TicketClaim::default();
        config.session_storage = Arc::new(Self {
            max_sessions: self.max_sessions,
            tickets: Arc::clone(&self.tickets),
            attempt: Some(Arc::downgrade(&claim.0)),
        });
        (Arc::new(config), claim)
    }

    pub fn has_ticket(&self, session: SessionId) -> bool {
        let mut inventory = self.tickets.lock().unwrap();
        inventory.expire(Instant::now());
        inventory
            .sessions
            .get(&session)
            .is_some_and(|s| !s.ids.is_empty())
    }

    pub fn can_recover(&self, session: SessionId) -> bool {
        let mut inventory = self.tickets.lock().unwrap();
        let now = Instant::now();
        inventory.expire(now);
        inventory
            .sessions
            .get_mut(&session)
            .is_some_and(|s| !s.ids.is_empty() || s.claims.any(now))
    }

    pub fn open_session(&self, session: SessionId) -> bool {
        let mut inventory = self.tickets.lock().unwrap();
        if inventory.sessions.len() >= self.max_sessions {
            return false;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = inventory.sessions.entry(session) {
            slot.insert(SessionInventory::default());
            true
        } else {
            false
        }
    }

    pub fn retire_session(&self, session: SessionId) {
        let mut inventory = self.tickets.lock().unwrap();
        inventory.last_recovery.remove(&session);
        if let Some(mut state) = inventory.sessions.remove(&session) {
            state.claims.invalidate();
            for id in state.ids {
                inventory.tickets.remove(&id);
            }
        }
    }

    pub(crate) fn recover_full_inventory(&self, session: SessionId) {
        self.recover_full_inventory_at(session, Instant::now());
    }

    fn recover_full_inventory_at(&self, session: SessionId, now: Instant) {
        let mut inventory = self.tickets.lock().unwrap();
        inventory.expire(now);
        if !inventory
            .sessions
            .get(&session)
            .is_some_and(|s| s.ids.len() == MAX_TICKETS_PER_SESSION)
            || inventory
                .last_recovery
                .get(&session)
                .is_some_and(|last| now.duration_since(*last) < Duration::from_secs(1))
        {
            return;
        }
        inventory.last_recovery.insert(session, now);
        let ids = std::mem::take(&mut inventory.sessions.get_mut(&session).unwrap().ids);
        for id in ids {
            inventory.tickets.remove(&id);
        }
    }

    fn insert(
        &self,
        key: Vec<u8>,
        value: Vec<u8>,
        application_data: &[u8],
        now: Instant,
    ) -> Option<u32> {
        let value = Zeroizing::new(value);
        let id = TicketId::try_from(key.as_slice()).ok()?;
        let session = SessionId::from_be_bytes(application_data.try_into().ok()?);
        let mut inventory = self.tickets.lock().unwrap();
        inventory.expire(now);
        if inventory.tickets.contains_key(&id) {
            return None;
        }
        let ids = &mut inventory.sessions.get_mut(&session)?.ids;
        if ids.len() >= MAX_TICKETS_PER_SESSION {
            return None;
        }
        ids.insert(id);
        let expires = now + Duration::from_secs(u64::from(LIFETIME_SECONDS));
        inventory.tickets.insert(
            id,
            Ticket {
                session,
                expires,
                value,
            },
        );
        inventory.next_expiry = Some(
            inventory
                .next_expiry
                .map_or(expires, |next| next.min(expires)),
        );
        Some(LIFETIME_SECONDS)
    }

    fn consume(&self, key: &[u8], clock: impl FnOnce() -> Instant) -> Option<Vec<u8>> {
        let id = TicketId::try_from(key).ok()?;
        let mut inventory = self.tickets.lock().unwrap();
        let mut ticket = inventory.tickets.remove(&id)?;
        let state = inventory.sessions.get_mut(&ticket.session)?;
        state.ids.remove(&id);
        let now = clock();
        if now >= ticket.expires {
            return None;
        }
        state
            .claims
            .register(self.attempt.as_ref(), now, ticket.expires)?;
        Some(std::mem::take(&mut *ticket.value))
    }
}

impl StoresServerSessions for SessionTicketStore {
    fn put(&self, _key: Vec<u8>, value: Vec<u8>) -> bool {
        drop(Zeroizing::new(value));
        false
    }

    fn put_tls13(&self, key: Vec<u8>, value: Vec<u8>, application_data: &[u8]) -> Option<u32> {
        self.insert(key, value, application_data, Instant::now())
    }

    fn get(&self, _key: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        self.consume(key, Instant::now)
    }

    fn can_cache(&self) -> bool {
        self.max_sessions > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn last_ticket_is_viable_only_while_its_unexpired_claim_lives() {
        let mut store = SessionTicketStore::new(1);
        let session = SessionId::new(33);
        assert!(store.open_session(session));
        let binding = session.to_be_bytes();
        let acquire = |store: &mut SessionTicketStore| {
            let claim = TicketClaim::default();
            store.attempt = Some(Arc::downgrade(&claim.0));
            assert!(!store.can_recover(session));
            assert!(store.put_tls13(vec![1; 32], vec![2], &binding).is_some());
            assert!(store.has_ticket(session));
            assert_eq!(store.take(&[1; 32]), Some(vec![2]));
            assert!(!store.has_ticket(session));
            assert!(store.can_recover(session));
            assert!(claim.valid());
            assert!(store.take(&[1; 32]).is_none());
            claim
        };
        drop(acquire(&mut store));
        assert!(!store.can_recover(session));
        let expired = acquire(&mut store);
        tokio::time::advance(Duration::from_secs(120)).await;
        assert!(!store.can_recover(session));
        assert!(!expired.valid());
        let retired = acquire(&mut store);
        store.retire_session(session);
        assert!(!retired.valid());
        assert!(!store.can_recover(session));
        assert!(store.open_session(session));
        assert!(!store.can_recover(session));
        assert!(!retired.valid());
    }

    #[test]
    fn consumes_a_ticket_once_across_concurrent_attempts() {
        let store = SessionTicketStore::new(1);
        let session = SessionId::new(1);
        assert!(store.open_session(session));
        let key = [0; 32];
        assert_eq!(
            store.put_tls13(key.to_vec(), vec![12], &session.to_be_bytes()),
            Some(LIFETIME_SECONDS)
        );
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| store.take(&key));
            let second = scope.spawn(|| store.take(&key));
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert_eq!(
            results.into_iter().flatten().collect::<Vec<_>>(),
            [vec![12]]
        );
    }

    #[test]
    fn replaces_a_lost_refill_without_growing_the_inventory() {
        let store = SessionTicketStore::new(1);
        let session = SessionId::new(1);
        assert!(store.open_session(session));
        let binding = session.to_be_bytes();
        let now = Instant::now();
        for round in 0..2 {
            let start = round * MAX_TICKETS_PER_SESSION as u8;
            for id in start..start + MAX_TICKETS_PER_SESSION as u8 {
                assert!(store.put_tls13(vec![id; 32], vec![id], &binding).is_some());
            }
            assert!(store.put_tls13(vec![99; 32], vec![], &binding).is_none());
            if round == 0 {
                store.recover_full_inventory_at(session, now);
            }
        }
        assert!(store.take(&[0; 32]).is_none());
        store.recover_full_inventory_at(session, now);
        assert_eq!(store.take(&[8; 32]), Some(vec![8]));
    }

    #[test]
    fn enforces_inventory_expiry_and_session_retirement() {
        let store = SessionTicketStore::new(1);
        let session = SessionId::new(1);
        let other = SessionId::new(2);
        let binding = session.to_be_bytes();
        let now = Instant::now();
        assert!(store.open_session(session));
        assert!(!store.open_session(other));
        assert_eq!(
            store.insert(vec![0; 32], vec![], &other.to_be_bytes(), now),
            None
        );

        for id in 0..MAX_TICKETS_PER_SESSION as u8 {
            assert!(
                store
                    .insert(vec![id; 32], vec![id], &binding, now)
                    .is_some()
            );
        }
        assert_eq!(store.insert(vec![9; 32], vec![], &binding, now), None);

        let deadline = now + Duration::from_secs(u64::from(LIFETIME_SECONDS));
        assert_eq!(store.consume(&[0; 32], || deadline), None);
        assert!(
            store
                .insert(vec![9; 32], vec![9], &binding, deadline)
                .is_some()
        );
        store.retire_session(session);
        assert_eq!(store.consume(&[9; 32], || deadline), None);
        assert_eq!(store.insert(vec![9; 32], vec![], &binding, deadline), None);
        assert!(store.open_session(other));
    }
}
