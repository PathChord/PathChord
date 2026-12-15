//! Per-adapter QUIC connection ownership and bounded UDP association dispatch.

use std::{
    collections::BTreeMap,
    future::Future,
    ops::Deref,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use bytes::Bytes;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

use crate::TransitError;

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ASSOCIATION_QUEUE_BYTES: usize = 256 * 1024;
const CONNECTION_QUEUE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug)]
pub(crate) struct SessionCache<S> {
    slot: Arc<Mutex<Option<Entry<S>>>>,
    connecting: tokio::sync::Mutex<()>,
}

impl<S> Default for SessionCache<S> {
    fn default() -> Self {
        Self {
            slot: Arc::default(),
            connecting: tokio::sync::Mutex::new(()),
        }
    }
}

#[derive(Debug)]
struct Entry<S> {
    network: Option<crate::outbound::NetworkId>,
    session: Arc<S>,
    leases: usize,
    expires: Option<tokio::time::Instant>,
    timer: Option<tokio::task::JoinHandle<()>>,
}

impl<S> Drop for Entry<S> {
    fn drop(&mut self) {
        if let Some(timer) = self.timer.take() {
            timer.abort();
        }
    }
}

#[derive(Debug)]
pub(crate) struct Lease<S: Send + Sync + 'static> {
    session: Arc<S>,
    slot: Weak<Mutex<Option<Entry<S>>>>,
}

impl<S: Send + Sync + 'static> SessionCache<S> {
    pub(crate) async fn acquire(
        &self,
        healthy: impl Fn(&S) -> bool,
        connect: impl Future<Output = Result<S, TransitError>>,
    ) -> Result<Lease<S>, TransitError> {
        self.acquire_with(|session| healthy(session).then_some(()), connect)
            .await
            .map(|(lease, ())| lease)
    }

    // Reserve the flow resource while selecting the connection. A last available
    // association ID cannot disappear between selection and registration.
    pub(crate) async fn acquire_with<T>(
        &self,
        reserve: impl Fn(&S) -> Option<T>,
        connect: impl Future<Output = Result<S, TransitError>>,
    ) -> Result<(Lease<S>, T), TransitError> {
        // Serialize establishing a connection. A cancelled dial publishes nothing.
        let _dial = self.connecting.lock().await;
        {
            let mut slot = self.slot.lock().expect("QUIC session cache");
            if let Some(entry) = slot.as_mut()
                && entry.network == crate::outbound::current_network()
                && entry
                    .expires
                    .is_none_or(|at| tokio::time::Instant::now() < at)
                && let Some(resource) = reserve(&entry.session)
            {
                if let Some(timer) = entry.timer.take() {
                    timer.abort();
                }
                entry.expires = None;
                entry.leases += 1;
                return Ok((
                    Lease {
                        session: Arc::clone(&entry.session),
                        slot: Arc::downgrade(&self.slot),
                    },
                    resource,
                ));
            }
            // When UDP has consumed the ID space, the carrier can still serve
            // TCP if its replacement fails or the dial is cancelled.
        }
        let session = Arc::new(connect.await?);
        let resource = reserve(&session)
            .ok_or_else(|| TransitError::Connection("new QUIC connection unavailable".into()))?;
        *self.slot.lock().expect("QUIC session cache") = Some(Entry {
            network: crate::outbound::current_network(),
            session: Arc::clone(&session),
            leases: 1,
            expires: None,
            timer: None,
        });
        Ok((
            Lease {
                session,
                slot: Arc::downgrade(&self.slot),
            },
            resource,
        ))
    }
}

impl<S: Send + Sync + 'static> Deref for Lease<S> {
    type Target = S;
    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

impl<S: Send + Sync + 'static> Drop for Lease<S> {
    fn drop(&mut self) {
        let Some(slot) = self.slot.upgrade() else {
            return;
        };
        let mut state = slot.lock().expect("QUIC session cache");
        let Some(entry) = state.as_mut() else { return };
        if !Arc::ptr_eq(&entry.session, &self.session) {
            return;
        }
        entry.leases -= 1;
        if entry.leases != 0 {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            state.take();
            return;
        };
        let deadline = tokio::time::Instant::now() + IDLE_TIMEOUT;
        let slot = Arc::downgrade(&slot);
        entry.expires = Some(deadline);
        entry.timer = Some(runtime.spawn(async move {
            tokio::time::sleep_until(deadline).await;
            if let Some(slot) = slot.upgrade() {
                let mut state = slot.lock().expect("QUIC session cache");
                if state
                    .as_ref()
                    .is_some_and(|entry| entry.expires == Some(deadline))
                {
                    state.take();
                }
            }
        }));
    }
}

#[derive(Debug)]
pub(crate) struct Associations {
    state: Mutex<Routes>,
    budget: Arc<Semaphore>,
}

#[derive(Debug, Default)]
struct Routes {
    next: u64,
    closed: bool,
    senders: BTreeMap<u32, Route>,
}

#[derive(Debug)]
struct Route {
    sender: mpsc::Sender<QueuedPacket>,
    budget: Arc<Semaphore>,
}

#[derive(Debug)]
struct QueuedPacket {
    bytes: Bytes,
    _permits: [OwnedSemaphorePermit; 2],
}

impl Default for Associations {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            budget: Arc::new(Semaphore::new(CONNECTION_QUEUE_BYTES)),
        }
    }
}

impl Associations {
    pub(crate) fn register(self: &Arc<Self>, max_id: u32) -> Result<Association, TransitError> {
        let mut routes = self.state.lock().expect("QUIC association routes");
        if routes.closed || routes.next > u64::from(max_id) {
            return Err(TransitError::Connection(
                "QUIC association unavailable".into(),
            ));
        }
        // Never recycle an ID on a live connection. Late packets cannot alias a later flow.
        let id = routes.next as u32;
        routes.next += 1;
        let (sender, receiver) = mpsc::channel(64);
        routes.senders.insert(
            id,
            Route {
                sender,
                budget: Arc::new(Semaphore::new(ASSOCIATION_QUEUE_BYTES)),
            },
        );
        Ok(Association {
            id,
            receiver,
            routes: Arc::clone(self),
        })
    }

    pub(crate) fn dispatch(&self, id: u32, bytes: Bytes) {
        let routes = self.state.lock().expect("QUIC association routes");
        let size = bytes.len() as u32;
        if let Some(route) = routes.senders.get(&id)
            && let Ok(local) = Arc::clone(&route.budget).try_acquire_many_owned(size)
            && let Ok(global) = Arc::clone(&self.budget).try_acquire_many_owned(size)
        {
            let _ = route.sender.try_send(QueuedPacket {
                bytes,
                _permits: [local, global],
            });
        }
    }

    pub(crate) fn close(&self) {
        let mut routes = self.state.lock().expect("QUIC association routes");
        routes.closed = true;
        routes.senders.clear();
    }
}

#[derive(Debug)]
pub(crate) struct Association {
    pub(crate) id: u32,
    receiver: mpsc::Receiver<QueuedPacket>,
    routes: Arc<Associations>,
}

impl Association {
    pub(crate) async fn receive(&mut self) -> Result<Bytes, TransitError> {
        self.receiver
            .recv()
            .await
            .map(|packet| packet.bytes)
            .ok_or_else(|| TransitError::Connection("QUIC association closed".into()))
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.routes
            .state
            .lock()
            .expect("QUIC association routes")
            .senders
            .remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[tokio::test(start_paused = true)]
    async fn overlapping_and_sequential_leases_share_until_last_release_plus_idle_timeout() {
        let cache = SessionCache::default();
        let dials = AtomicU32::new(0);
        let lease = || {
            cache.acquire(|_| true, async {
                Ok(dials.fetch_add(1, Ordering::Relaxed))
            })
        };
        let (a, b) = tokio::join!(lease(), lease());
        let a = a.unwrap();
        drop(b.unwrap());
        tokio::time::advance(IDLE_TIMEOUT * 2).await;
        assert_eq!(*a, 0);
        assert_eq!(*lease().await.unwrap(), 0);
        drop(a);
        tokio::time::advance(IDLE_TIMEOUT - Duration::from_secs(1)).await;
        assert_eq!(*lease().await.unwrap(), 0);
        tokio::time::advance(Duration::from_secs(2)).await;
        assert!(cache.slot.lock().unwrap().is_some());
        tokio::time::advance(IDLE_TIMEOUT).await;
        tokio::task::yield_now().await;
        assert!(cache.slot.lock().unwrap().is_none());
        assert_eq!(*lease().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn closed_session_replaced_without_disrupting_its_outstanding_lease() {
        let cache = SessionCache::default();
        let first = cache.acquire(|_| true, async { Ok(10) }).await.unwrap();
        let next = cache
            .acquire(|value| *value == 20, async { Ok(20) })
            .await
            .unwrap();
        assert_eq!(*first, 10);
        drop(first);
        assert_eq!(cache.slot.lock().unwrap().as_ref().unwrap().leases, 1);
        drop(cache);
        assert_eq!(*next, 20);
    }

    #[tokio::test]
    async fn concurrent_final_id_reservations_move_only_the_next_udp_flow_to_a_new_connection() {
        let cache: SessionCache<Arc<Associations>> = SessionCache::default();
        let connect = || async { Ok(Arc::new(Associations::default())) };
        let udp = || cache.acquire_with(|routes| routes.register(1).ok(), connect());
        let (first, id0) = udp().await.unwrap();
        let (a, b) = tokio::join!(udp(), udp());
        let ((last, id1), (next, new_id0)) = (a.unwrap(), b.unwrap());
        assert!(Arc::ptr_eq(&first, &last));
        assert!(!Arc::ptr_eq(&first, &next));
        assert_eq!((id0.id, id1.id, new_id0.id), (0, 1, 0));
        let (_, id1) = udp().await.unwrap();
        let tcp = cache.acquire(|_| true, connect()).await.unwrap();
        assert!(Arc::ptr_eq(&tcp, &next));
        assert_eq!(id1.id, 1);
    }

    #[tokio::test]
    async fn a_failed_udp_rollover_preserves_the_previous_carrier_for_tcp() {
        let cache = SessionCache::default();
        let (first, _) = cache
            .acquire_with(
                |routes: &Arc<Associations>| routes.register(0).ok(),
                async { Ok(Arc::new(Associations::default())) },
            )
            .await
            .unwrap();
        let failed = cache
            .acquire_with(|routes| routes.register(0).ok(), async {
                Err(TransitError::Connection("replacement failed".into()))
            })
            .await;
        assert!(failed.is_err());
        let tcp = cache
            .acquire(|_| true, async {
                panic!("should retain healthy TCP carrier")
            })
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&tcp, &first));
    }

    #[tokio::test]
    async fn a_full_association_queue_leaves_capacity_for_its_sibling() {
        let routes = Arc::new(Associations::default());
        let first = routes.register(2).unwrap();
        let mut second = routes.register(2).unwrap();
        let large = Bytes::from(vec![0; 65_536]);
        for _ in 0..5 {
            routes.dispatch(first.id, large.clone());
        }
        routes.dispatch(second.id, Bytes::from_static(b"reply"));
        assert_eq!(
            routes.budget.available_permits(),
            CONNECTION_QUEUE_BYTES - ASSOCIATION_QUEUE_BYTES - 5
        );
        assert_eq!(&second.receive().await.unwrap()[..], b"reply");
        drop(first);
        assert_eq!(routes.budget.available_permits(), CONNECTION_QUEUE_BYTES);
    }

    #[tokio::test]
    async fn routes_isolate_associations_and_never_reuse_released_ids() {
        let routes = Arc::new(Associations::default());
        let mut first = routes.register(2).unwrap();
        let mut second = routes.register(2).unwrap();
        routes.dispatch(second.id, Bytes::from_static(b"second"));
        routes.dispatch(first.id, Bytes::from_static(b"first"));
        assert_eq!(&first.receive().await.unwrap()[..], b"first");
        let old = first.id;
        drop(first);
        routes.dispatch(old, Bytes::from_static(b"late"));
        let mut third = routes.register(2).unwrap();
        assert_ne!(old, third.id);
        assert!(routes.register(2).is_err());
        assert_eq!(&second.receive().await.unwrap()[..], b"second");
        routes.close();
        assert!(third.receive().await.is_err());
    }
}
