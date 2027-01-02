//! App-private synchronization actions. Callers select data and an operation,
//! never a transport actor, capability list, signer, file or endpoint path.
use crate::{
    Actor, ErrorCode, GenerationExpectation, LOCAL_API_VERSION, RequestEnvelope,
    SyncOperation as Op, SyncRole,
};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NativeSync {
    operation: Op,
    body: Value,
    generation: Option<u64>,
    #[serde(default)]
    preview: bool,
}

impl NativeSync {
    pub fn request(
        self,
        actor: &str,
        request_id: String,
        writable: bool,
    ) -> Result<RequestEnvelope, ErrorCode> {
        let op = self.operation;
        let invalid = ErrorCode::ValidationFailed;
        let denied = ErrorCode::CapabilityDenied;
        let fields = self.body.as_object().ok_or(invalid)?;
        let (allowed, review): (&[&str], bool) = match op {
            Op::Status => (&[], false),
            Op::History | Op::Diff | Op::Fetch | Op::Pull => (&["source"], false),
            Op::Invite => (&["source", "grant", "expires_at"], false),
            Op::Join => (&["invitation"], false),
            Op::Configure => (&["settings", "token"], false),
            Op::Recover
                if matches!(
                    self.body["action"].as_str(),
                    Some("inspect" | "resume" | "confirm" | "defer")
                ) =>
            {
                (&["source", "action", "page"], true)
            }
            Op::Detach => (&["source"], true),
            Op::Trust if fields.contains_key("sharing") => (&["source", "sharing"], true),
            Op::Review => (
                &[
                    "source",
                    "commit_id",
                    "group_id",
                    "confirm_delete",
                    "accept_sensitive",
                    "identity",
                ],
                true,
            ),
            Op::Link | Op::Merge | Op::Restore => (&["source", "commit_id", "group_id"], true),
            Op::Localize => (&["source", "resource"], true),
            Op::Commit => (&["source", "resources"], false),
            Op::Push | Op::Cancel => (&["source", "commit_id"], false),
            _ => return Err(denied),
        };
        if op.is_mutation() && !writable {
            return Err(denied);
        }
        if self.preview && !review
            || fields
                .keys()
                .any(|name| !allowed.contains(&name.as_str()) && name != "preview_id")
            || fields.contains_key("preview_id") != (review && !self.preview)
            || (self.generation.is_some() != (op.is_mutation() && !self.preview))
        {
            return Err(invalid);
        }
        if matches!(op, Op::Review | Op::Link | Op::Merge | Op::Restore)
            && !fields.contains_key("group_id")
        {
            return Err(invalid);
        }
        if op == Op::Join
            && (self.body["invitation"]["kind"] != "pathchord-sync-invitation"
                || self.body["invitation"]["version"] != 1)
        {
            return Err(invalid);
        }
        if op == Op::Invite && self.body["grant"]["permission"] != "read" {
            return Err(denied);
        }
        let mut caps = op.capabilities().to_vec();
        if op == Op::Review {
            caps.push("config:apply");
            if fields.contains_key("accept_sensitive") {
                caps.push("sync:write");
            }
            if self.body["identity"] == true {
                caps.push("enrollment:write");
            }
        }
        let (operation, body) = if self.preview {
            caps.push("sync:read");
            (
                Op::Preview,
                json!({"operation":op.as_str(),"body":self.body}),
            )
        } else {
            (op, self.body)
        };
        let request = RequestEnvelope {
            api_version: LOCAL_API_VERSION.into(),
            actor: Actor {
                id: actor.into(),
                capabilities: caps.into_iter().map(str::to_owned).collect(),
            },
            request_id,
            operation: operation.as_str().into(),
            expected_generation: self.generation.map(|value| GenerationExpectation {
                scope: "sync".into(),
                value,
            }),
            body,
        };
        operation
            .authorize(&request, SyncRole::Ingress)
            .map_err(|e| e.code)?;
        Ok(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(input: Value, writable: bool) -> Result<RequestEnvelope, ErrorCode> {
        serde_json::from_value::<NativeSync>(input)
            .map_err(|_| ErrorCode::ValidationFailed)?
            .request("app", "request".into(), writable)
    }
    #[test]
    fn native_actions_never_delegate_authority_or_signing() {
        for operation in [
            "sync.sign",
            "sync.initialize_signing",
            "sync.export",
            "sync.trust",
            "sync.preview",
        ] {
            assert_eq!(
                request(json!({"operation":operation,"body":{}}), true),
                Err(ErrorCode::CapabilityDenied)
            );
        }
        for value in [
            json!({"operation":"sync.status","actor":"other","body":{}}),
            json!({"operation":"sync.status","body":{"token":"secret"}}),
            json!({"operation":"sync.join","body":{"invitation":{"kind":"pairing"}},"generation":1}),
            json!({"operation":"sync.detach","generation":1,"body":{"source":"id"}}),
            json!({"operation":"sync.invite","body":{"grant":{"permission":"admin"}},"generation":1}),
        ] {
            assert!(request(value, true).is_err());
        }
        let preview = json!({"operation":"sync.review","preview":true,"body":{"group_id":"g","commit_id":"c","source":"s"}});
        assert!(request(preview.clone(), false).is_err());
        let r = request(preview, true).unwrap();
        assert_eq!(r.operation, "sync.preview");
        assert!(r.expected_generation.is_none());
        assert_eq!(
            r.actor.capabilities,
            ["sync:trust", "config:apply", "sync:read"]
        );
        let r = request(
            json!({"operation":"sync.fetch","generation":12,"body":{"source":"s"}}),
            true,
        )
        .unwrap();
        assert_eq!(r.expected_generation.unwrap().scope, "sync");
        assert_eq!(r.actor.capabilities, ["sync:write"]);
    }
}
