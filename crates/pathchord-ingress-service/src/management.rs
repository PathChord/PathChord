//! A bounded, app-private adapter to the Ingress management service. Android
//! never supplies an actor, capabilities, or a raw request envelope.
use std::collections::VecDeque;
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
    mpsc,
};
use std::time::Duration;

use pathchord_core::management::{
    Actor, GenerationExpectation, LOCAL_API_VERSION, RequestEnvelope,
};
use pathchord_ingress::{IngressDataPlane, LocalControlDispatcher, SubscriptionId, TunTraffic};
use pathchord_policy::TransitProxyId;
use pathchord_transit::DynamicTransitSnapshot;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::{Mutex, RwLock};

const MAX_ROWS: usize = 256;
const MAX_PENDING: usize = 8;
const MAX_REPLAYS: usize = 256;
const CAPABILITIES: &[&str] = &[
    "status:read",
    "nodes:read",
    "nodes:write",
    "connections:read",
    "subscriptions:read",
    "subscriptions:write",
    "metrics:read",
];
static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
pub struct EmbeddedManagement(tokio::sync::mpsc::Sender<Call>);
pub struct EmbeddedReceiver(
    tokio::sync::mpsc::Receiver<Call>,
    pub(crate) Option<pathchord_ingress::DeviceRouting>,
);

pub fn embedded_management() -> (EmbeddedManagement, EmbeddedReceiver) {
    let (tx, rx) = tokio::sync::mpsc::channel(MAX_PENDING);
    (EmbeddedManagement(tx), EmbeddedReceiver(rx, None))
}

struct Call {
    command: AppCommand,
    response: mpsc::SyncSender<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum AppCommand {
    Device(Command),
    Sync(SyncCall),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SyncCall {
    request_id: String,
    sync: pathchord_control::native_sync::NativeSync,
}

#[derive(Debug, Clone, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Command {
    op: Op,
    request_id: Option<String>,
    generation: Option<u64>,
    id: Option<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Op {
    Snapshot,
    Refresh,
    Select,
    Probe,
}

fn error(code: &str) -> Value {
    json!({"ok":false,"error":code})
}

impl Op {
    fn allowed(self, actor: &Actor) -> bool {
        let capability = match self {
            Op::Snapshot => &[
                "status:read",
                "nodes:read",
                "subscriptions:read",
                "connections:read",
                "metrics:read",
            ][..],
            Op::Refresh => &["subscriptions:write"][..],
            Op::Select | Op::Probe => &["nodes:write"][..],
        };
        actor.id == "android-app"
            && capability
                .iter()
                .all(|cap| actor.capabilities.iter().any(|c| c == cap))
    }
}

impl EmbeddedManagement {
    /// Invoke from a blocking application worker, never a Tokio reactor thread.
    pub fn request(&self, input: &str) -> String {
        if input.len() > 16 * 1024 {
            return error("RESOURCE_LIMIT").to_string();
        }
        let Ok(command) = serde_json::from_str(input) else {
            return error("MALFORMED_REQUEST").to_string();
        };
        let timeout = match &command {
            AppCommand::Device(_) if input.len() > 2048 => {
                return error("RESOURCE_LIMIT").to_string();
            }
            AppCommand::Device(_) => 4,
            AppCommand::Sync(_) => 35,
        };
        let (response, rx) = mpsc::sync_channel(1);
        if let Err(err) = self.0.try_send(Call { command, response }) {
            return error(match err {
                tokio::sync::mpsc::error::TrySendError::Closed(_) => "UNAVAILABLE",
                tokio::sync::mpsc::error::TrySendError::Full(_) => "RESOURCE_LIMIT",
            })
            .to_string();
        }
        rx.recv_timeout(Duration::from_secs(timeout))
            .unwrap_or_else(|_| error("UNAVAILABLE").to_string())
    }
}

#[derive(Default)]
struct State {
    publication: Option<(u64, u64)>,
    generation: u64,
    selected: Option<TransitProxyId>,
    replays: VecDeque<(Command, Value)>,
}

impl EmbeddedReceiver {
    #[must_use]
    pub fn with_routes(mut self, routes: pathchord_ingress::DeviceRouting) -> Self {
        self.1 = Some(routes);
        self
    }

    pub(super) async fn run(
        mut self,
        control: Arc<Mutex<LocalControlDispatcher>>,
        plane: Arc<IngressDataPlane>,
        traffic: TunTraffic,
        probe_enabled: bool,
        dynamic: Arc<RwLock<DynamicTransitSnapshot>>,
        refresh_requested: &tokio::sync::Notify,
    ) {
        let actor = Actor {
            id: "android-app".into(),
            capabilities: CAPABILITIES.iter().map(|cap| cap.to_string()).collect(),
        };
        let mut state = State::default();
        let mut probes = tokio::task::JoinSet::new();
        while let Some(call) = self.0.recv().await {
            let command = match call.command {
                AppCommand::Device(command) => command,
                AppCommand::Sync(action) => {
                    use pathchord_core::management::ManagementDispatcher;
                    let response = match action.sync.request(&actor.id, action.request_id, true) {
                        Ok(request) => {
                            control
                                .lock()
                                .await
                                .dispatch_from(
                                    request,
                                    pathchord_core::management::ManagementSource::Local,
                                )
                                .await
                        }
                        Err(code) => {
                            let _ = call
                                .response
                                .send(json!({"ok":false,"error":{"code":code}}).to_string());
                            continue;
                        }
                    };
                    let _ = call.response.send(
                        serde_json::to_string(&response)
                            .unwrap_or_else(|_| error("UNAVAILABLE").to_string()),
                    );
                    continue;
                }
            };
            // Take the publication lock in the same order as the subscription
            // worker. An inventory replacement cannot race an accepted choice.
            let mut dispatcher = control.lock().await;
            let epoch = dynamic.read().await.generation;
            let mut response = state
                .execute(
                    &actor,
                    &command,
                    &mut dispatcher,
                    &plane,
                    &traffic,
                    epoch,
                    probe_enabled,
                    refresh_requested,
                )
                .await;
            drop(dispatcher);
            if response
                .as_object_mut()
                .and_then(|object| object.remove("probeQueued"))
                .is_some()
            {
                while probes.try_join_next().is_some() {}
                if probes.is_empty() {
                    let plane = plane.clone();
                    probes.spawn(async move {
                        plane.probe_transits().await;
                    });
                }
            }
            let _ = call.response.send(response.to_string());
        }
    }
}

impl State {
    fn advance(&mut self) {
        self.generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &mut self,
        actor: &Actor,
        command: &Command,
        dispatcher: &mut LocalControlDispatcher,
        plane: &IngressDataPlane,
        traffic: &TunTraffic,
        epoch: u64,
        probe_enabled: bool,
        refresh_requested: &tokio::sync::Notify,
    ) -> Value {
        if !command.op.allowed(actor) {
            return error("CAPABILITY_DENIED");
        }
        let snapshot = dispatcher.service().current_snapshot();
        let publication = (snapshot.generation, epoch);
        if self.publication != Some(publication) {
            self.publication = Some(publication);
            self.advance();
        }
        if command.op == Op::Snapshot {
            return self.snapshot(dispatcher, plane, traffic).await;
        }
        let Some(request_id) = command
            .request_id
            .as_ref()
            .filter(|s| !s.is_empty() && s.len() <= 128)
        else {
            return error("MALFORMED_REQUEST");
        };
        if let Some((previous, result)) = self
            .replays
            .iter()
            .find(|(c, _)| c.request_id == command.request_id)
        {
            if previous != command {
                return error("IDEMPOTENCY_CONFLICT");
            }
            return result.clone();
        }
        let result = if command.generation != Some(self.generation) {
            error("GENERATION_CONFLICT")
        } else {
            match command.op {
                Op::Snapshot => unreachable!(),
                Op::Refresh => {
                    let Some(id) = command
                        .id
                        .as_ref()
                        .and_then(|id| SubscriptionId::new(id.clone()).ok())
                    else {
                        return error("VALIDATION_FAILED");
                    };
                    let Some(sub) = snapshot.subscriptions.get(&id) else {
                        return error("NOT_FOUND");
                    };
                    let response = dispatcher.dispatch(RequestEnvelope {
                        api_version: LOCAL_API_VERSION.into(),
                        operation: "subscriptions.refresh".into(),
                        request_id: request_id.clone(),
                        actor: actor.clone(),
                        expected_generation: Some(GenerationExpectation {
                            scope: "configuration".into(),
                            value: snapshot.generation,
                        }),
                        body: json!({"id":id.as_str(),"revision":sub.revision}),
                    });
                    if response.ok {
                        // Notify retains one permit until the worker rescans
                        // the durable queue, including requests during a fetch.
                        refresh_requested.notify_one();
                    }
                    json!({"ok":response.ok,"error":response.error.map(|e|e.code)})
                }
                Op::Select => {
                    let Some(id) = command
                        .id
                        .as_ref()
                        .and_then(|id| pathchord_ingress::NodeId::new(id.clone()).ok())
                    else {
                        return error("VALIDATION_FAILED");
                    };
                    let transit = TransitProxyId::new(id.as_str());
                    if !snapshot.nodes.contains_key(&id)
                        || !plane
                            .transit_observations()
                            .await
                            .get(&transit)
                            .is_some_and(|node| node.adapter_ready)
                    {
                        error("NOT_ELIGIBLE")
                    } else {
                        self.selected =
                            (self.selected.as_ref() != Some(&transit)).then_some(transit);
                        plane.set_preferred_proxy(self.selected.clone());
                        self.advance();
                        json!({"ok":true})
                    }
                }
                Op::Probe if probe_enabled => json!({"ok":true,"probeQueued":true}),
                Op::Probe => error("PROBE_UNAVAILABLE"),
            }
        };
        let mut receipt = result.clone();
        if let Some(obj) = receipt.as_object_mut() {
            obj.remove("probeQueued");
        }
        if self.replays.len() >= MAX_REPLAYS {
            self.replays.pop_front();
        }
        self.replays.push_back((command.clone(), receipt));
        result
    }

    async fn snapshot(
        &self,
        dispatcher: &LocalControlDispatcher,
        plane: &IngressDataPlane,
        traffic: &TunTraffic,
    ) -> Value {
        let snapshot = dispatcher.service().current_snapshot();
        let observations = dispatcher.service().observation_snapshot();
        let readiness = plane.transit_observations().await;
        // Allowlist fields individually. In particular, never serialize an
        // entire subscription spec, diagnostic text, header or engine document.
        let nodes: Vec<_> = snapshot.nodes.keys().take(MAX_ROWS).map(|id| {
            let transit = TransitProxyId::new(id.as_str());
            let observed = observations.nodes.get(id);
            let probe = readiness.get(&transit);
            let eligible = probe.is_some_and(|p| p.adapter_ready);
            let protocol = observations.node_metadata.get(id).and_then(|meta| meta.protocol.as_ref());
            let state = observed.map(|node| format!("{:?}",node.state).to_ascii_lowercase()).unwrap_or_else(|| "unknown".into());
            let diagnostic = observed.and_then(|n| n.diagnostic.as_ref()).map(|diag| &diag.code);
            json!({
                "id": id.as_str(), "protocol": protocol, "state": state,
                "eligible": eligible, "selected": eligible && self.selected.as_ref() == Some(&transit),
                "rttMs": probe.and_then(|p| p.rtt_ms), "diagnostic": diagnostic
            })
        }).collect();
        let subscriptions: Vec<_> = snapshot.subscriptions.iter().take(MAX_ROWS).map(|(id, sub)| {
            let count = observations.subscription_runtime.get(id).map_or(0, |s| s.imported_node_count);
            json!({
                "id": id.as_str(), "state": format!("{:?}", sub.refresh_state).to_ascii_lowercase(),
                "enabled": sub.spec.enabled, "count": count,
            })
        }).collect();
        let (sent, received, active) = traffic.snapshot(MAX_ROWS);
        let (hits, unresolved) = plane
            .device_routing()
            .map(|r| r.counts())
            .unwrap_or_default();
        let connections: Vec<_> = active
            .into_iter()
            .map(|c| {
                json!({
                    "id": c.id.to_string(), "protocol": c.protocol, "target": c.target.to_string(),
                    "state": "active", "sentBytes": c.sent, "receivedBytes": c.received
                })
            })
            .collect();
        let egresses: Vec<_> = observations
            .sessions
            .values()
            .take(MAX_ROWS)
            .map(|s| json!({
                "id":s.egress_id,"readyPaths":s.ready_paths,
                "suspended":s.state == pathchord_core::SessionState::Suspended,
                "suspensionCount":s.suspension.count,"suspensionRecoveries":s.suspension.recoveries,
                "suspensionDurationMs":s.suspension.duration_ms,
                "suspensionLastReason":s.suspension.last_reason,
                "suspensionUdpDrops":s.suspension.udp_drops
            }))
            .collect();
        json!({
            "ok":true,"generation":self.generation,
            "sessions":observations.runtime.sessions,"streams":observations.runtime.streams,
            "readyPaths":observations.runtime.ready_paths,"egresses":egresses,
            "sentBytes":sent,"receivedBytes":received,"nodes":nodes,
            "routeHits":hits,"routeMisses":unresolved,
            "subscriptions":subscriptions,"connections":connections
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn actor_cannot_import_another_apps_capabilities() {
        let mut actor = Actor {
            id: "untrusted".into(),
            capabilities: CAPABILITIES.iter().map(|v| v.to_string()).collect(),
        };
        assert!(!Op::Snapshot.allowed(&actor));
        actor.id = "android-app".into();
        assert!(Op::Snapshot.allowed(&actor));
        actor.capabilities.retain(|cap| !cap.ends_with(":write"));
        assert!(!Op::Select.allowed(&actor));
        assert!(!Op::Refresh.allowed(&actor));
        assert!(!Op::Probe.allowed(&actor));
        assert!(Op::Snapshot.allowed(&actor));
    }

    #[test]
    fn full_or_closed_queue_rejects_immediately() {
        let (manager, receiver) = embedded_management();
        let request = r#"{"op":"snapshot"}"#;
        for _ in 0..MAX_PENDING {
            manager
                .0
                .try_send(Call {
                    command: serde_json::from_str(request).unwrap(),
                    response: mpsc::sync_channel(1).0,
                })
                .unwrap();
        }
        assert!(manager.request(request).contains("RESOURCE_LIMIT"));
        drop(receiver);
        assert!(manager.request(request).contains("UNAVAILABLE"));
    }
}
