//! Atomically release refreshed subscriptions and install their validated
//! adapters. The worker prepares network and credential state before entry.

use super::*;
use crate::{IngressControlService, NodeId};
use pathchord_policy::SubscriptionId;
use pathchord_transit::{DynamicNodeState, SubscriptionManager};

impl IngressDataPlane {
    /// Call while holding the control dispatcher. Taking the configuration
    /// gate once prevents a new flow from selecting a partially installed set.
    pub async fn publish_subscription_nodes(
        &self,
        manager: &mut SubscriptionManager,
        mut ids: BTreeSet<TransitProxyId>,
        release: &BTreeSet<SubscriptionId>,
        control: &IngressControlService,
    ) -> BTreeMap<TransitProxyId, pathchord_transit::NodeDiagnostic> {
        let _configuration = self.configuration_gate.write().await;
        for source in release {
            if self.release_subscription_inner(source.as_str()).await {
                ids.extend(
                    manager
                        .snapshot()
                        .nodes
                        .iter()
                        .filter(|(_, node)| &node.source_subscription == source)
                        .map(|(id, _)| id.clone()),
                );
            }
        }
        let mut diagnostics = BTreeMap::new();
        for id in ids {
            let snapshot = manager.snapshot();
            let Some(node) = snapshot.nodes.get(&id) else {
                continue;
            };
            let admin = NodeId::new(id.as_str())
                .ok()
                .and_then(|id| control.node_admin(&id))
                .cloned()
                .unwrap_or_default();
            let mut status = TransitProxyRuntimeStatus {
                state: RuntimeNodeState::Ready,
                capabilities: BTreeSet::new(),
                labels: admin.labels,
                tags: admin.tags,
                selection_score: 1,
                quota_remaining: node
                    .usage
                    .as_ref()
                    .and_then(|usage| usage.remaining_bytes()),
                traffic_multiplier_basis_points: node
                    .usage
                    .as_ref()
                    .and_then(|usage| usage.traffic_multiplier_basis_points),
            };
            if let Some(admission) = snapshot.validated_admission(&node.config.id) {
                let adapter = admission.adapter();
                status.capabilities = adapter_capabilities(adapter.as_ref(), &node.config);
                let outcome = self
                    .register_dynamic_transit_inner(
                        node.config.clone(),
                        adapter,
                        status,
                        Some(admission),
                    )
                    .await;
                if outcome == DynamicTransitRegistration::Registered {
                    continue;
                }
                manager.reject_admitted_adapter(&id);
                diagnostics.insert(
                    id,
                    pathchord_transit::NodeDiagnostic {
                        code: pathchord_transit::NodeUnavailableReason::AdapterUnavailable,
                        fields: Vec::new(),
                        message: "node adapter could not be installed".into(),
                    },
                );
                continue;
            }
            status.state = match node.state {
                DynamicNodeState::Draining => RuntimeNodeState::Draining,
                _ => RuntimeNodeState::Down,
            };
            self.publish_dynamic_status_inner(node.config.clone(), status)
                .await;
        }
        diagnostics
    }
}
