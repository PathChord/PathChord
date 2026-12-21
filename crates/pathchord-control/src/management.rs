//! Typed operations shared by desktop management adapters. Actor identity,
//! target ownership and grants come from the host, never tool arguments.
use crate::{Actor, GenerationExpectation, LOCAL_API_VERSION, RequestEnvelope};
use serde_json::json;

pub const MCP_SCOPES: &[&str] = &[
    "status:read",
    "metrics:read",
    "logs:read",
    "diagnostics:run",
    "profiles:read",
    "profiles:write",
    "nodes:read",
    "nodes:write",
    "subscriptions:read",
    "subscriptions:write",
    "routing:read",
    "routing:write",
    "dns:read",
    "dns:write",
    "geodata:read",
    "geodata:write",
    "enrollment:read",
    "enrollment:write",
    "service:control",
    "system-proxy:write",
    "config:read",
    "config:apply",
    "config:rollback",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    IndependentAttachment,
    Owned,
    DirectCli,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change<'a> {
    Probe,
    Prefer(Option<&'a str>),
    ProxyRulePin {
        rule_id: &'a str,
        node_id: Option<&'a str>,
    },
    Refresh {
        id: &'a str,
        revision: u64,
    },
    EnableProxy(&'a str),
    DisableProxy,
}

impl Change<'_> {
    pub fn scope(self) -> &'static str {
        match self {
            Self::Probe | Self::Prefer(_) | Self::ProxyRulePin { .. } => "nodes:write",
            Self::Refresh { .. } => "subscriptions:write",
            Self::EnableProxy(_) | Self::DisableProxy => "system_proxy:write",
        }
    }

    /// Narrow an authenticated desktop grant before passing it to the
    /// OS-protected Ingress adapter. The remote caller never supplies an actor.
    pub fn delegated(
        self,
        target: Target,
        client: &str,
        key: &str,
        generation: u64,
    ) -> Result<RequestEnvelope, &'static str> {
        if target != Target::Owned
            || !matches!(
                self,
                Self::Probe | Self::Prefer(_) | Self::ProxyRulePin { .. }
            )
        {
            return Err("denied");
        }
        if client.len() != 32
            || !client.bytes().all(|b| b.is_ascii_hexdigit())
            || key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err("invalid");
        }
        let mut req = self.request(target, "desktop", format!("mcp-{client}-{key}"), generation)?;
        req.operation = format!("mcp.{}", req.operation);
        req.body = json!({"client":client,"arguments":req.body});
        Ok(req)
    }

    pub fn request(
        self,
        target: Target,
        actor: &str,
        request_id: String,
        generation: u64,
    ) -> Result<RequestEnvelope, &'static str> {
        if target == Target::IndependentAttachment {
            return Err("independent");
        }
        if let Self::Prefer(Some(id)) = self
            && (id.is_empty() || id.len() > 255 || id.chars().any(char::is_control))
        {
            return Err("invalid");
        }
        let (operation, body) = match self {
            Self::Probe => ("nodes.probe", json!({})),
            Self::Prefer(node) => ("nodes.prefer", json!({"node_id":node})),
            Self::ProxyRulePin { rule_id, node_id } => (
                if node_id.is_some() {
                    "proxy_rules.pin"
                } else {
                    "proxy_rules.unpin"
                },
                json!({"rule_id":rule_id,"node_id":node_id}),
            ),
            Self::Refresh { id, revision } => (
                "subscriptions.refresh",
                json!({"id":id,"revision":revision}),
            ),
            Self::EnableProxy(id) => ("system_proxy.enable", json!({"listener_id":id})),
            Self::DisableProxy => ("system_proxy.disable", json!({})),
        };
        Ok(RequestEnvelope {
            api_version: LOCAL_API_VERSION.into(),
            actor: Actor {
                id: actor.into(),
                capabilities: vec![self.scope().into()],
            },
            request_id,
            expected_generation: Some(GenerationExpectation {
                scope: "configuration".into(),
                value: generation,
            }),
            operation: operation.into(),
            body,
        })
    }
}

pub fn status(actor: impl Into<String>, request_id: String) -> RequestEnvelope {
    RequestEnvelope {
        api_version: LOCAL_API_VERSION.into(),
        actor: Actor {
            id: actor.into(),
            capabilities: vec!["status:read".into()],
        },
        request_id,
        expected_generation: None,
        operation: "status.get".into(),
        body: json!({}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delegation_is_limited_to_owned_nodes_and_preserves_validation() {
        let client = "a".repeat(32);
        for change in [Change::Probe, Change::Prefer(Some("office"))] {
            let delegated = change.delegated(Target::Owned, &client, "one", 7).unwrap();
            let gui = change
                .request(Target::Owned, "desktop", "1".into(), 7)
                .unwrap();
            let cli = change
                .request(Target::DirectCli, "cli", "2".into(), 7)
                .unwrap();
            assert_eq!(delegated.body["arguments"], gui.body);
            assert_eq!(cli.body, gui.body);
            assert_eq!(delegated.expected_generation, cli.expected_generation);
            assert_eq!(delegated.actor.capabilities, vec!["nodes:write"]);
            assert!(
                change
                    .delegated(Target::IndependentAttachment, &client, "one", 7)
                    .is_err()
            );
            assert!(change.delegated(Target::Owned, &client, "", 7).is_err());
        }
        assert!(
            Change::DisableProxy
                .delegated(Target::Owned, &client, "one", 7)
                .is_err()
        );
        for id in ["", "bad\n", &"a".repeat(256)] {
            let change = Change::Prefer(Some(id));
            assert!(change.delegated(Target::Owned, &client, "key", 7).is_err());
            for target in [Target::Owned, Target::DirectCli] {
                assert!(change.request(target, "actor", "key".into(), 7).is_err());
            }
        }
    }
    #[test]
    fn attachments_cannot_write_and_adapters_preserve_observed_generation() {
        for change in [
            Change::Probe,
            Change::Prefer(Some("a")),
            Change::Prefer(None),
            Change::Refresh {
                id: "b",
                revision: 4,
            },
            Change::EnableProxy("c"),
            Change::DisableProxy,
        ] {
            assert_eq!(
                change
                    .request(Target::IndependentAttachment, "desktop", "a".into(), 7)
                    .unwrap_err(),
                "independent"
            );
            let mut reference = None;
            for (target, actor) in [
                (Target::Owned, "desktop"),
                (Target::Owned, "mcp"),
                (Target::DirectCli, "operator"),
            ] {
                let r = change.request(target, actor, "a".into(), 7).unwrap();
                assert_eq!(r.actor.id, actor);
                let generation = r.expected_generation.unwrap();
                assert_eq!(generation.scope, "configuration");
                assert_eq!(generation.value, 7);
                let wire = (r.operation, r.actor.capabilities, r.body);
                assert_eq!(reference.get_or_insert(wire.clone()), &wire);
            }
        }
    }
}
