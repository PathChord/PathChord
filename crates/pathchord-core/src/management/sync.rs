//! Role-local synchronization control registry. API Token rights, private
//! signer approval and effective resource permissions are checked separately
//! by the role that owns the transaction, including on receipt replay.

use super::{
    Actor, ErrorBody, ErrorCode, LOCAL_API_VERSION, ManagementSource, RequestEnvelope,
    ResponseEnvelope,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncRole {
    Ingress,
    Egress,
}

impl SyncRole {
    pub const fn peer_capability(self) -> &'static str {
        match self {
            Self::Ingress => "enrollment:write",
            Self::Egress => "authorization:write",
        }
    }
}

macro_rules! operations {
    ($($operation:ident => $name:literal, [$($cap:literal),+];)+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        pub enum SyncOperation {
            $(#[serde(rename = $name)] $operation,)+
        }
        impl SyncOperation {
            pub const ALL: &'static [Self] = &[$(Self::$operation,)+];
            pub fn parse(name:&str)->Option<Self>{
                match name { $($name=>Some(Self::$operation),)+ _=>None }
            }
            pub const fn as_str(self)->&'static str{
                match self { $( Self::$operation=>$name, )+ }
            }
            pub const fn capabilities(self)-> &'static [&'static str]{
                match self { $( Self::$operation=>&[$($cap),+], )+ }
            }
        }
    };
}

operations! {
    Status => "sync.status", ["sync:read"];
    Diff => "sync.diff", ["sync:read"];
    History => "sync.history", ["sync:read"];
    Preview => "sync.preview", ["sync:read"];
    Fetch => "sync.fetch", ["sync:write"];
    Pull => "sync.pull", ["sync:write", "config:apply"];
    Commit => "sync.commit", ["sync:write", "config:read"];
    Merge => "sync.merge", ["sync:write", "config:apply"];
    Restore => "sync.restore", ["sync:write", "config:apply"];
    Cancel => "sync.cancel", ["sync:write"];
    Push => "sync.push", ["sync:write"];
    Export => "sync.export", ["sync:write", "config:read"];
    Localize => "sync.localize", ["sync:write", "config:apply"];
    Link => "sync.link", ["sync:write", "config:apply"];
    Configure => "sync.configure", ["sync:admin"];
    Invite => "sync.invite", ["sync:admin"];
    Join => "sync.join", ["sync:admin"];
    Detach => "sync.detach", ["sync:admin", "config:apply"];
    Migrate => "sync.migrate", ["sync:admin"];
    Recover => "sync.recover", ["sync:admin","sync:trust","config:apply"];
    Trust => "sync.trust", ["sync:trust"];
    Review => "sync.review", ["sync:trust"];
    Sign => "sync.sign", ["sync:trust", "sync:write"];
    InitializeSigning => "sync.initialize_signing", ["sync:admin", "sync:trust"];
}

fn error(code: ErrorCode, message: &str) -> ErrorBody {
    ErrorBody {
        code,
        message: message.into(),
        details: None,
    }
}

fn require(actor: &Actor, capability: &'static str) -> Result<(), ErrorBody> {
    if actor.capabilities.iter().any(|s| s == capability) {
        return Ok(());
    }
    Err(ErrorBody {
        code: ErrorCode::CapabilityDenied,
        message: "actor lacks the required capability".to_owned(),
        details: Some(json!({"capability":capability})),
    })
}

fn private_input(value: &Value) -> bool {
    match value {
        Value::Object(map) => map.iter().any(|(k, v)| {
            let name = k.to_ascii_lowercase().replace(['_', '-'], "");
            matches!(
                name.as_str(),
                "file"
                    | "path"
                    | "directory"
                    | "agent"
                    | "sshagent"
                    | "sshauthsock"
                    | "privatekey"
                    | "secret"
                    | "password"
                    | "passphrase"
                    | "token"
                    | "bearer"
                    | "invitation"
                    | "credentials"
                    | "keyfile"
                    | "keypath"
            ) || private_input(v)
        }),
        Value::Array(items) => items.iter().any(private_input),
        Value::String(s) => s.contains("PRIVATE KEY-----"),
        _ => false,
    }
}

impl SyncOperation {
    pub const fn is_mutation(self) -> bool {
        !matches!(
            self,
            Self::Status | Self::Diff | Self::History | Self::Preview
        )
    }

    pub const fn web_allowed(self) -> bool {
        !matches!(
            self,
            Self::Invite
                | Self::Join
                | Self::Sign
                | Self::Migrate
                | Self::Recover
                | Self::Configure
                | Self::Trust
                | Self::Export
        )
    }

    pub fn permitted(self, actor: &Actor, source: ManagementSource) -> bool {
        !actor.id.is_empty()
            && (source != ManagementSource::Web || self.web_allowed())
            && self
                .capabilities()
                .iter()
                .all(|cap| require(actor, cap).is_ok())
    }

    /// The role invokes this for each actual peer mutation it resolves from
    /// a grant, review or detach, even when no peer was named by the caller.
    pub fn require_peer(actor: &Actor, role: SyncRole) -> Result<(), ErrorBody> {
        require(actor, role.peer_capability())
    }

    fn authorize_body(
        self,
        actor: &Actor,
        role: SyncRole,
        source: ManagementSource,
        body: &Value,
    ) -> Result<(), ErrorBody> {
        for cap in self.capabilities() {
            require(actor, cap)?;
        }
        if !body.is_object() {
            return Err(error(
                ErrorCode::ValidationFailed,
                "sync body must be an object",
            ));
        }
        if source == ManagementSource::Web && !self.web_allowed()
            || (source == ManagementSource::Web
                || matches!(self, Self::Sign | Self::InitializeSigning))
                && private_input(body)
        {
            return Err(error(
                ErrorCode::CapabilityDenied,
                "operation requires a trusted local client",
            ));
        }
        if self == Self::Preview {
            if body.as_object().is_none_or(|o| o.len() != 2) {
                return Err(error(
                    ErrorCode::ValidationFailed,
                    "invalid sync preview body",
                ));
            }
            let target = body
                .get("operation")
                .and_then(Value::as_str)
                .and_then(Self::parse)
                .filter(|op| op.is_mutation())
                .ok_or_else(|| error(ErrorCode::ValidationFailed, "invalid sync preview target"))?;
            return target.authorize_body(actor, role, source, &body["body"]);
        }
        if body.get("credentials").is_some() || body.get("accept_sensitive").is_some() {
            if self != Self::Review
                || role != SyncRole::Ingress
                || source != ManagementSource::Local
                || body.get("identity").is_some()
                || body.get("group_id").is_none()
            {
                return Err(error(
                    ErrorCode::CapabilityDenied,
                    "private bindings require local configuration review",
                ));
            }
            require(actor, "sync:write")?;
        }
        if self == Self::Review && body.get("group_id").is_some() {
            require(actor, "config:apply")?;
        }
        if matches!(self, Self::Trust | Self::Review | Self::Detach)
            && [
                "peer",
                "grant",
                "grants",
                "identity",
                "ingress_id",
                "egress_id",
            ]
            .iter()
            .any(|k| body.get(*k).is_some())
        {
            Self::require_peer(actor, role)?;
        }
        Ok(())
    }

    pub fn authorize(self, request: &RequestEnvelope, role: SyncRole) -> Result<(), ErrorBody> {
        self.authorize_from(request, role, ManagementSource::Local)
    }

    pub fn authorize_from(
        self,
        request: &RequestEnvelope,
        role: SyncRole,
        source: ManagementSource,
    ) -> Result<(), ErrorBody> {
        if request.api_version != LOCAL_API_VERSION || request.operation != self.as_str() {
            return Err(error(
                ErrorCode::UnsupportedOperation,
                "unrecognized sync operation",
            ));
        }
        if request.actor.id.trim().is_empty()
            || request.actor.id.len() > 255
            || request.actor.id.chars().any(char::is_control)
        {
            return Err(error(
                ErrorCode::AuthenticationRequired,
                "actor identity required",
            ));
        }
        self.authorize_body(&request.actor, role, source, &request.body)?;
        if request.request_id.trim().is_empty()
            || request.request_id.len() > 255
            || request.request_id.chars().any(char::is_control)
        {
            return Err(error(
                ErrorCode::ValidationFailed,
                "valid request ID required",
            ));
        }
        if request
            .expected_generation
            .as_ref()
            .map_or(self.is_mutation(), |g| g.scope != "sync")
        {
            return Err(error(
                ErrorCode::ValidationFailed,
                "sync generation required",
            ));
        }
        Ok(())
    }
}

/// Handlers are supplied by role services and own independent sync storage.
/// Dispatch only an authenticated transport actor. Never pass a serialized
/// actor or transport origin supplied inside the operation body.
#[async_trait]
pub trait SyncDispatcher: Send + Sync + 'static {
    async fn dispatch_sync(
        &self,
        request: RequestEnvelope,
        source: ManagementSource,
    ) -> ResponseEnvelope;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::management::GenerationExpectation;

    fn request(op: SyncOperation, caps: &[&str], body: Value) -> RequestEnvelope {
        RequestEnvelope {
            api_version: LOCAL_API_VERSION.to_owned(),
            operation: op.as_str().into(),
            body,
            actor: Actor {
                id: "operator".into(),
                capabilities: caps.iter().map(|v| v.to_string()).collect(),
            },
            expected_generation: op.is_mutation().then_some(GenerationExpectation {
                scope: "sync".into(),
                value: 3,
            }),
            request_id: "request".into(),
        }
    }
    #[test]
    fn registry_round_trips_and_a_write_alone_cannot_initialize_signing() {
        for &op in SyncOperation::ALL {
            assert_eq!(SyncOperation::parse(op.as_str()), Some(op));
            assert_eq!(serde_json::to_value(op).unwrap(), json!(op.as_str()));
            assert!(!op.permitted(
                &Actor {
                    id: "anon".into(),
                    capabilities: vec![]
                },
                ManagementSource::Local
            ));
        }
        assert_eq!(SyncOperation::parse("sync.execute_command"), None);
        for role in [SyncRole::Ingress, SyncRole::Egress] {
            for (op, body) in [
                (
                    SyncOperation::InitializeSigning,
                    json!({"source":"a","preview_id":"one"}),
                ),
                (
                    SyncOperation::Preview,
                    json!({"operation":"sync.initialize_signing","body":{"source":"a"}}),
                ),
            ] {
                for missing in ["sync:admin", "sync:trust"] {
                    let r = request(
                        op,
                        &["sync:read", missing, "sync:write", "force"],
                        body.clone(),
                    );
                    assert_eq!(
                        op.authorize(&r, role).unwrap_err().code,
                        ErrorCode::CapabilityDenied
                    );
                }
                let r = request(op, &["sync:read", "sync:admin", "sync:trust"], body);
                op.authorize_from(&r, role, ManagementSource::Web).unwrap();
            }
        }
    }

    #[test]
    fn web_never_receives_a_private_signer_or_secret_bearing_operation() {
        for target in [
            SyncOperation::Sign,
            SyncOperation::Invite,
            SyncOperation::Join,
            SyncOperation::Export,
            SyncOperation::Migrate,
            SyncOperation::Recover,
        ] {
            let req = request(target, target.capabilities(), json!({}));
            assert_eq!(
                target
                    .authorize_from(&req, SyncRole::Ingress, ManagementSource::Web)
                    .unwrap_err()
                    .code,
                ErrorCode::CapabilityDenied
            );
            let req = request(
                SyncOperation::Preview,
                &["sync:read", "sync:write", "sync:admin", "sync:trust"],
                json!({"operation":target.as_str(),"body":{}}),
            );
            assert!(
                SyncOperation::Preview
                    .authorize_from(&req, SyncRole::Egress, ManagementSource::Web)
                    .is_err()
            );
        }
        for v in [
            json!({"ssh_agent":"forbidden"}),
            json!({"publication":[{"privateKey":"/tmp/forbidden"}]}),
            json!({"token":"private-marker"}),
        ] {
            let op = SyncOperation::InitializeSigning;
            let req = request(op, op.capabilities(), v);
            for transport in [ManagementSource::Local, ManagementSource::Web] {
                let err = op
                    .authorize_from(&req, SyncRole::Ingress, transport)
                    .unwrap_err();
                assert_eq!(err.code, ErrorCode::CapabilityDenied);
                assert!(
                    !serde_json::to_string(&err)
                        .unwrap()
                        .contains("private-marker")
                );
            }
        }
    }

    #[test]
    fn reject_force_and_wrong_scope_and_require_the_owning_peer_permission() {
        let op = SyncOperation::Review;
        let mut req = request(
            op,
            &["sync:trust", "authorization:write", "force"],
            json!({"peer":"a"}),
        );
        assert!(op.authorize(&req, SyncRole::Ingress).is_err());
        op.authorize(&req, SyncRole::Egress).unwrap();
        req.expected_generation.as_mut().unwrap().scope = "authorization".into();
        assert_eq!(
            op.authorize(&req, SyncRole::Egress).unwrap_err().code,
            ErrorCode::ValidationFailed
        );
        req.expected_generation = None;
        assert!(op.authorize(&req, SyncRole::Egress).is_err());
    }
}
