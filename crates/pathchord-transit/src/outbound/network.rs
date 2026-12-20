//! Process-local Android routing and outer transport accounting. One service
//! owns the policy. Every physical socket retains its original network lease.
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Shutdown};
use std::sync::{Arc, Mutex, RwLock, Weak};
use tokio::sync::watch;

pub type NetworkId = u64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    System,
    Cold,
    Hot,
    Aggregate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetworkPlan {
    pub generation: u64,
    pub mode: NetworkMode,
    pub primary: Option<NetworkId>,
    pub cellular: Option<NetworkId>,
    pub suppress_cellular_copies: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Wifi,
    Cellular,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, serde::Serialize)]
struct Network {
    id: NetworkId,
    kind: Kind,
    metered: bool,
    roaming: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Update {
    generation: u64,
    mode: NetworkMode,
    primary: Option<NetworkId>,
    cellular: Option<NetworkId>,
    networks: Vec<Network>,
    consent: bool,
    allow_roaming: bool,
    suppress_copies: bool,
    limit: Option<u64>,
    used: u64,
    epoch: u64,
}

pub trait NetworkHost: Send + Sync + 'static {
    fn bind(&self, fd: i32, id: NetworkId) -> bool;
    #[cfg(target_os = "linux")]
    fn device(&self, _id: NetworkId) -> Option<&str> {
        None
    }
    /// Optional desktop source binding, before the socket is connected.
    fn source(&self, _id: NetworkId, _ipv4: bool) -> io::Result<Option<IpAddr>> {
        Ok(None)
    }
    fn resolve(&self, host: &str, id: NetworkId) -> io::Result<Vec<IpAddr>>;
    fn persist(&self, epoch: u64, used: u64, settle: bool) -> bool;
}

static OWNER: RwLock<Option<Arc<Manager>>> = RwLock::new(None);
tokio::task_local! { static BINDING: NetworkId; }

pub async fn with_network<F: Future>(id: NetworkId, future: F) -> F::Output {
    BINDING.scope(id, future).await
}

fn manager() -> Option<Arc<Manager>> {
    OWNER.read().unwrap_or_else(|e| e.into_inner()).clone()
}

pub fn network_changes() -> Option<watch::Receiver<NetworkPlan>> {
    manager().map(|m| m.plan.subscribe())
}
pub fn network_plan() -> Option<NetworkPlan> {
    manager().map(|m| *m.plan.borrow())
}
pub(crate) fn current_network() -> Option<NetworkId> {
    BINDING
        .try_with(|id| *id)
        .ok()
        .or_else(|| network_plan()?.primary)
}
pub fn report_network_state(egress: &str, state: &'static str) {
    if let Some(m) = manager() {
        m.lock().egresses.insert(egress.to_owned(), state);
    }
}
pub fn network_usage() -> String {
    manager().map_or_else(|| "{}".into(), |m| m.usage().to_string())
}
pub fn network_changed(json: &str) -> bool {
    manager().is_some_and(|m| m.update(json).is_ok())
}

#[derive(Clone, Copy, Default)]
struct Count {
    sent: u64,
    received: u64,
}

struct State {
    update: Update,
    earlier: Count,
    bytes: BTreeMap<NetworkId, (Network, Count)>,
    egresses: BTreeMap<String, &'static str>,
    reserved: u64,
    failed: bool,
    closed: bool,
    sockets: Vec<Weak<Binding>>,
}
struct Manager {
    state: Mutex<State>,
    plan: watch::Sender<NetworkPlan>,
    host: Arc<dyn NetworkHost>,
}
pub struct NetworkGuard(Arc<Manager>);

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "physical network unavailable or restricted",
    )
}

impl Update {
    fn parse(s: &str) -> io::Result<Self> {
        let next: Self = serde_json::from_str(s).map_err(|_| denied())?;
        if next.networks.len() > 32
            || next.networks.iter().enumerate().any(|(i, n)| {
                n.id == 0
                    || n.id > i64::MAX as u64
                    || next.networks[..i].iter().any(|p| p.id == n.id)
            })
            || next.limit.is_some_and(|v| v > i64::MAX as u64)
            || next.used > i64::MAX as u64
            || next.epoch > i64::MAX as u64
        {
            return Err(denied());
        }
        Ok(next)
    }
    fn blocked(&self) -> bool {
        self.limit.is_some_and(|max| self.used >= max)
    }
    fn find(&self, id: u64) -> Option<Network> {
        self.networks.iter().copied().find(|n| n.id == id)
    }
    fn allowed(&self, n: Network, failed: bool) -> bool {
        (!n.roaming || self.allow_roaming)
            && (!n.metered || (!failed && !self.blocked()))
            && (n.kind != Kind::Cellular || self.mode == NetworkMode::System || self.consent)
    }
    fn plan(&self, failed: bool) -> NetworkPlan {
        let eligible = |id| self.find(id).filter(|n| self.allowed(*n, failed));
        let mut primary = self.primary.and_then(eligible);
        let cell = self
            .cellular
            .and_then(eligible)
            .filter(|n| n.kind == Kind::Cellular);
        if self.mode != NetworkMode::System && primary.is_none() && self.primary.is_some() {
            primary = cell;
        }
        let primary = primary.map(|n| n.id);
        let cellular =
            if primary.is_some_and(|id| self.find(id).is_some_and(|n| n.kind == Kind::Cellular)) {
                primary
            } else if matches!(self.mode, NetworkMode::Hot | NetworkMode::Aggregate)
                && primary.is_some()
            {
                cell.map(|n| n.id)
            } else {
                None
            };
        NetworkPlan {
            generation: self.generation,
            mode: self.mode,
            primary,
            cellular,
            suppress_cellular_copies: self.suppress_copies,
        }
    }
}

pub fn install_network(host: Arc<dyn NetworkHost>, json: &str) -> io::Result<NetworkGuard> {
    let update = Update::parse(json)?;
    let mut owner = OWNER.write().unwrap_or_else(|e| e.into_inner());
    if owner.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "network host already installed",
        ));
    }
    let (plan, _) = watch::channel(update.plan(false));
    let bytes = update
        .networks
        .iter()
        .map(|n| (n.id, (*n, Count::default())))
        .collect();
    let manager = Arc::new(Manager {
        host,
        plan,
        state: Mutex::new(State {
            earlier: Count::default(),
            bytes,
            reserved: update.used,
            update,
            failed: false,
            closed: false,
            egresses: BTreeMap::new(),
            sockets: vec![],
        }),
    });
    *owner = Some(manager.clone());
    Ok(NetworkGuard(manager))
}

impl Drop for NetworkGuard {
    fn drop(&mut self) {
        let mut owner = OWNER.write().unwrap_or_else(|e| e.into_inner());
        let mut state = self.0.lock();
        state.closed = true;
        self.0.publish(&mut state);
        if !state.failed && state.reserved != state.update.used {
            self.0
                .host
                .persist(state.update.epoch, state.update.used, true);
        }
        owner.take();
    }
}

impl Manager {
    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn publish(&self, state: &mut State) {
        let mut plan = state.update.plan(state.failed);
        if state.closed {
            plan.primary = None;
            plan.cellular = None;
        }
        state.sockets.retain(|weak| {
            let Some(socket) = weak.upgrade() else {
                return false;
            };
            if !socket.allowed(plan) {
                socket
                    .revoked
                    .store(true, std::sync::atomic::Ordering::Release);
                let _ = socket.close.shutdown(Shutdown::Both);
                return false;
            }
            true
        });
        self.plan.send_if_modified(|old| {
            if *old == plan {
                return false;
            }
            *old = plan;
            true
        });
    }

    fn update(&self, json: &str) -> io::Result<()> {
        let mut next = Update::parse(json)?;
        let mut state = self.lock();
        if state.closed {
            return Err(denied());
        }
        if next.generation <= state.update.generation || next.epoch < state.update.epoch {
            return Ok(());
        }
        // A copy-eligible cellular carrier cannot be demoted after admission.
        // Retire it before notifying the pool to negotiate a restricted replacement.
        if next.suppress_copies && !state.update.suppress_copies {
            for socket in state.sockets.iter().filter_map(Weak::upgrade) {
                if state
                    .update
                    .find(socket.id)
                    .is_some_and(|n| n.kind == Kind::Cellular)
                {
                    socket
                        .revoked
                        .store(true, std::sync::atomic::Ordering::Release);
                    let _ = socket.close.shutdown(Shutdown::Both);
                }
            }
        }
        if next.epoch == state.update.epoch {
            // A persisted high-water mark may include unused prepaid bytes.
            if next.used > state.reserved {
                state.reserved = next.used;
                state.update.used = next.used;
            }
            next.used = state.update.used;
        } else {
            state.reserved = next.used;
            state.failed = false;
        }
        for n in &next.networks {
            state.bytes.entry(n.id).or_insert((*n, Count::default())).0 = *n;
        }
        // Retain aggregate usage of evicted generations, with bounded display history.
        while state.bytes.len() > 64 {
            let Some(id) = state
                .bytes
                .keys()
                .copied()
                .find(|id| next.find(*id).is_none())
            else {
                break;
            };
            if let Some((_, c)) = state.bytes.remove(&id) {
                state.earlier.sent = state.earlier.sent.saturating_add(c.sent);
                state.earlier.received = state.earlier.received.saturating_add(c.received);
            }
        }
        state.update = next;
        self.publish(&mut state);
        Ok(())
    }

    fn usage(&self) -> Value {
        let s = self.lock();
        let p = s.update.plan(s.failed);
        let mode = match p.mode {
            NetworkMode::Hot if p.cellular.is_none() => NetworkMode::Cold,
            NetworkMode::Aggregate if p.cellular.is_none() || p.cellular == p.primary => {
                NetworkMode::System
            }
            m => m,
        };
        let reason = if s.failed {
            Some("accounting_unavailable")
        } else if s.update.blocked() {
            Some("limit_reached")
        } else if p.primary.is_none() {
            Some("offline")
        } else if mode != p.mode {
            Some("secondary_unavailable")
        } else {
            None
        };
        let networks:Vec<_>=s.bytes.values().map(|(n,c)|json!({"id":n.id,"kind":n.kind,"metered":n.metered,"roaming":n.roaming,"sent":c.sent,"received":c.received})).collect();
        json!({"mode":mode,"remaining":s.update.limit.map(|max|max.saturating_sub(s.update.used)),
            "used":s.update.used,"blocked":s.failed || s.update.blocked(),"networks":networks,
            "earlierSent":s.earlier.sent,"earlierReceived":s.earlier.received,
            "egresses":s.egresses,"reason":reason})
    }

    // Persist a bounded high-water mark before touching the socket. On a crash
    // unused credit stays charged, so a restart cannot replenish the allowance.
    fn reserve(&self, s: &mut State, bytes: u64) -> io::Result<()> {
        let needed = s.update.used.saturating_add(bytes);
        let max = s.update.limit.unwrap_or(i64::MAX as u64);
        if needed > max {
            return Err(denied());
        }
        if needed > s.reserved {
            let credit = needed.max(s.update.used.saturating_add(65536)).min(max);
            if !self.host.persist(s.update.epoch, credit, false) {
                s.failed = true;
                self.publish(s);
                return Err(denied());
            }
            s.reserved = credit;
        }
        Ok(())
    }
}

struct Binding {
    manager: Arc<Manager>,
    id: NetworkId,
    close: socket2::Socket,
    revoked: std::sync::atomic::AtomicBool,
}
impl Binding {
    fn allowed(&self, p: NetworkPlan) -> bool {
        p.primary == Some(self.id) || p.cellular == Some(self.id)
    }
}

#[derive(Clone, Default)]
pub(super) struct Lease(Option<Arc<Binding>>);
impl std::fmt::Debug for Lease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NetworkLease")
            .field(&self.0.as_ref().map(|b| b.id))
            .finish()
    }
}

impl Lease {
    #[cfg(unix)]
    pub(super) fn bind(socket: &impl std::os::fd::AsFd) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        Self::attach(
            socket2::SockRef::from(socket),
            Some(socket.as_fd().as_raw_fd()),
        )
    }

    #[cfg(windows)]
    pub(super) fn bind(socket: &impl std::os::windows::io::AsSocket) -> io::Result<Self> {
        Self::attach(socket2::SockRef::from(socket), None)
    }

    fn attach(socket: socket2::SockRef<'_>, fd: Option<i32>) -> io::Result<Self> {
        let Some(m) = manager() else {
            if cfg!(target_os = "android") {
                return Err(denied());
            }
            return Ok(Self(None));
        };
        let id = current_network().ok_or_else(denied)?;
        if !socket.local_addr()?.as_socket().is_some_and(|addr| {
            m.host
                .source(id, addr.is_ipv4())
                .is_ok_and(|source| source.is_none_or(|ip| ip == addr.ip()))
        }) {
            return Err(denied());
        }
        #[cfg(target_os = "linux")]
        if let Some(name) = m.host.device(id) {
            socket.bind_device(Some(name.as_bytes()))?;
        }
        let b = Arc::new(Binding {
            manager: m.clone(),
            id,
            close: socket.try_clone()?,
            revoked: false.into(),
        });
        if !b.allowed(*m.plan.borrow()) || fd.is_some_and(|fd| !m.host.bind(fd, id)) {
            return Err(denied());
        }
        let mut state = m.lock();
        if state.closed || !b.allowed(*m.plan.borrow()) {
            return Err(denied());
        }
        state.sockets.retain(|s| s.strong_count() > 0);
        state.sockets.push(Arc::downgrade(&b));
        Ok(Self(Some(b)))
    }

    // The closure performs one nonblocking syscall. Do not hold the ledger
    // across await points or charge WouldBlock and unsent tails.
    pub(super) fn io<T>(
        &self,
        send: Option<usize>,
        op: impl FnOnce() -> (T, usize),
    ) -> io::Result<T> {
        let Some(b) = &self.0 else { return Ok(op().0) };
        let m = &b.manager;
        let mut s = m.lock();
        if s.closed || b.revoked.load(std::sync::atomic::Ordering::Acquire) {
            return Err(denied());
        }
        let n = s.update.find(b.id).ok_or_else(denied)?;
        if n.metered {
            if !s.update.allowed(n, s.failed) {
                return Err(denied());
            }
            if let Some(amount) = send {
                m.reserve(&mut s, amount as u64)?;
            }
        }
        let (outcome, count) = op();
        if count != 0 {
            let bytes = count as u64;
            let counters = &mut s.bytes.get_mut(&b.id).expect("active generation").1;
            if send.is_some() {
                counters.sent = counters.sent.saturating_add(bytes);
            } else {
                counters.received = counters.received.saturating_add(bytes);
            }
            if n.metered {
                s.update.used = s.update.used.saturating_add(bytes).min(i64::MAX as u64);
                if s.update.used > s.reserved {
                    let credit = s
                        .update
                        .used
                        .saturating_add(65536)
                        .min(s.update.limit.unwrap_or(i64::MAX as u64))
                        .max(s.update.used);
                    s.failed = !m.host.persist(s.update.epoch, credit, false);
                    if !s.failed {
                        s.reserved = credit;
                    }
                }
                if s.update.blocked() || s.failed {
                    m.publish(&mut s);
                }
            }
        }
        Ok(outcome)
    }
}

pub(super) fn source(ipv4: bool) -> io::Result<Option<IpAddr>> {
    let Some(m) = manager() else {
        return Ok(None);
    };
    m.host.source(current_network().ok_or_else(denied)?, ipv4)
}

pub async fn lookup_host(
    (host, port): (&str, u16),
) -> io::Result<std::vec::IntoIter<std::net::SocketAddr>> {
    use std::net::SocketAddr;
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)].into_iter());
    }
    if let Some(m) = manager() {
        let id = current_network().ok_or_else(denied)?;
        let plan = *m.plan.borrow();
        if plan.primary != Some(id) && plan.cellular != Some(id) {
            return Err(denied());
        }
        let name = host.to_owned();
        let host = m.host.clone();
        let ips = tokio::task::spawn_blocking(move || host.resolve(&name, id))
            .await
            .map_err(io::Error::other)??;
        if m.lock().closed || *m.plan.borrow() != plan || ips.is_empty() {
            return Err(denied());
        }
        return Ok(ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect::<Vec<_>>()
            .into_iter());
    }
    if cfg!(target_os = "android") {
        return Err(denied());
    }
    Ok(tokio::net::lookup_host((host, port))
        .await?
        .collect::<Vec<_>>()
        .into_iter())
}
