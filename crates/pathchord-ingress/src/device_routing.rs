//! Per-activation routing state. Platform calls never run under policy or catalog locks.
use crate::DnsHints;
use pathchord_policy::{DeviceRoutes, FlowProtocol, PolicyContext, TargetHost};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
use tokio::sync::Semaphore;

type OwnerLookup = dyn Fn(FlowProtocol, SocketAddr, SocketAddr) -> Vec<String> + Send + Sync;

pub struct DeviceRouting {
    pub(crate) rules: DeviceRoutes,
    lookup: Arc<OwnerLookup>,
    lookups: Arc<Semaphore>,
    hints: Option<Arc<DnsHints>>,
    hits: Vec<AtomicU64>,
    unresolved: AtomicU64,
}

impl DeviceRouting {
    pub fn new(
        rules: DeviceRoutes,
        lookup: impl Fn(FlowProtocol, SocketAddr, SocketAddr) -> Vec<String> + Send + Sync + 'static,
    ) -> Self {
        Self {
            hits: (0..rules.len()).map(|_| AtomicU64::new(0)).collect(),
            unresolved: AtomicU64::new(0),
            hints: rules.needs_domains().then(|| Arc::new(DnsHints::default())),
            lookup: Arc::new(lookup),
            lookups: Arc::new(Semaphore::new(8)),
            rules,
        }
    }

    pub fn hints(&self) -> Option<Arc<DnsHints>> {
        self.hints.clone()
    }

    pub(crate) async fn match_flow(&self, ctx: &PolicyContext) -> Option<usize> {
        let TargetHost::Ip(ip) = ctx.target.host else {
            return None;
        };
        let apps = if self.rules.needs_apps() {
            let callback = Arc::clone(&self.lookup);
            let slot = self
                .lookups
                .clone()
                .acquire_owned()
                .await
                .expect("private semaphore");
            let (protocol, src, dst) = (
                ctx.protocol,
                ctx.source,
                SocketAddr::new(ip, ctx.target.port),
            );
            let result = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                callback(protocol, src, dst)
            })
            .await
            .unwrap_or_default();
            if result.is_empty() {
                self.unresolved.fetch_add(1, Ordering::Relaxed);
            }
            result
        } else {
            Vec::new()
        };
        let name = self.hints.as_ref().and_then(|h| h.lookup(ip));
        let i = self.rules.first_match(ctx, &apps, name.as_deref())?;
        self.hits[i].fetch_add(1, Ordering::Relaxed);
        Some(i)
    }

    pub fn counts(&self) -> (BTreeMap<&str, u64>, u64) {
        let hits = self
            .hits
            .iter()
            .enumerate()
            .map(|(i, h)| (self.rules.rule(i).id.as_str(), h.load(Ordering::Relaxed)))
            .collect();
        (hits, self.unresolved.load(Ordering::Relaxed))
    }
}
