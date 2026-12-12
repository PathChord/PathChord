use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use pathchord_core::SessionId;
use rustls::server::StoresServerSessions;
use zeroize::Zeroizing;

type TicketId = [u8; 32];

pub const MAX_TICKETS_PER_SESSION: usize = 8;
const LIFETIME_SECONDS: u32 = 120;

struct Ticket {
    session: SessionId,
    expires: Instant,
    value: Zeroizing<Vec<u8>>,
}

#[derive(Default)]
struct Inventory {
    tickets: HashMap<TicketId, Ticket>,
    sessions: HashMap<SessionId, HashSet<TicketId>>,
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
                self.sessions.get_mut(&ticket.session).unwrap().remove(id);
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
    tickets: Mutex<Inventory>,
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
            tickets: Mutex::new(Inventory::default()),
        }
    }

    pub fn open_session(&self, session: SessionId) -> bool {
        let mut inventory = self.tickets.lock().unwrap();
        if inventory.sessions.len() >= self.max_sessions {
            return false;
        }
        if let std::collections::hash_map::Entry::Vacant(slot) = inventory.sessions.entry(session) {
            slot.insert(HashSet::new());
            true
        } else {
            false
        }
    }

    pub fn retire_session(&self, session: SessionId) {
        let mut inventory = self.tickets.lock().unwrap();
        inventory.last_recovery.remove(&session);
        if let Some(ids) = inventory.sessions.remove(&session) {
            for id in ids {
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
            .is_some_and(|ids| ids.len() == MAX_TICKETS_PER_SESSION)
            || inventory
                .last_recovery
                .get(&session)
                .is_some_and(|last| now.duration_since(*last) < Duration::from_secs(1))
        {
            return;
        }
        inventory.last_recovery.insert(session, now);
        let ids = std::mem::take(inventory.sessions.get_mut(&session).unwrap());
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
        let ids = inventory.sessions.get_mut(&session)?;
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
        inventory
            .sessions
            .get_mut(&ticket.session)
            .unwrap()
            .remove(&id);
        if clock() >= ticket.expires {
            return None;
        }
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
