//! Desktop-only entry points. Pairing and synchronization invitations have
//! different lifetimes and must never be accepted by each other's importer.
use crate::{Host, Result, random_id};
use pathchord_control::{ErrorCode, SyncOperation, client::call_endpoint, native_sync::NativeSync};
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub(super) struct Pending {
    handle: String,
    expires: Instant,
    document: Zeroizing<String>,
}

impl Host {
    pub(super) fn sync_invitation(&mut self, text: Zeroizing<String>) -> Result<Value> {
        self.sync_pending = None;
        if self.owned.is_none() || text.len() > 16384 {
            return Err("denied");
        }
        let doc: Value = serde_json::from_str(&text).map_err(|_| "invalid")?;
        if doc["kind"] != "pathchord-sync-invitation"
            || doc["version"] != 1
            || !doc["origin"]
                .as_str()
                .is_some_and(|s| s.starts_with("https://"))
            || !doc["namespaceId"].is_string()
            || !doc["secret"].is_string()
        {
            return Err("invalid");
        }
        let handle = format!("{:032x}", random_id().map_err(|_| "control")?);
        let preview = json!({"handle":handle,"origin":doc["origin"],"source":doc["namespaceId"],"epoch":doc["epoch"],
            "expires":doc["expiresAt"],"permission":doc["grant"]["permission"]});
        self.sync_pending = Some(Pending {
            handle,
            expires: Instant::now() + Duration::from_secs(120),
            document: text,
        });
        Ok(preview)
    }

    pub(super) async fn sync_action(&mut self, command: NativeSync) -> Result<Value> {
        let id = format!("{:032x}", random_id().map_err(|_| "control")?);
        let mut request = command
            .request("desktop", id.clone(), self.owned.is_some())
            .map_err(|_| "denied")?;
        if request.operation == SyncOperation::Join.as_str() {
            let pending = self.sync_pending.take().ok_or("invalid")?;
            if request.body["invitation"]["handle"] != pending.handle
                || pending.expires <= Instant::now()
            {
                return Err("invalid");
            }
            request.body["invitation"] =
                serde_json::from_str(&pending.document).map_err(|_| "invalid")?;
        }
        let issue = request.operation == SyncOperation::Invite.as_str();
        let response = call_endpoint(self.endpoint()?, request)
            .await
            .map_err(|_| "control")?;
        if !response.ok {
            return Err(match response.error.map(|e| e.code) {
                Some(ErrorCode::GenerationConflict) => "conflict",
                Some(ErrorCode::CapabilityDenied) => "denied",
                _ => "control",
            });
        }
        if response.request_id != id || response.observed_generation.scope != "sync" {
            return Err("incompatible");
        }
        let mut result = response.result.ok_or("incompatible")?;
        if issue {
            let doc = &result["invitation"];
            if doc["kind"] != "pathchord-sync-invitation" || doc["version"] != 1 {
                return Err("invalid");
            }
            let bytes = Zeroizing::new(serde_json::to_vec(doc).map_err(|_| "invalid")?);
            let qr = qrcodegen::QrCode::encode_binary(&bytes, qrcodegen::QrCodeEcc::Medium)
                .map_err(|_| "invalid")?;
            let matrix = (0..qr.size())
                .map(|y| {
                    (0..qr.size())
                        .map(|x| qr.get_module(x, y))
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>();
            result = json!({"matrix":matrix,"expires":doc["expiresAt"]});
        }
        Ok(json!({"generation":response.observed_generation.value,"result":result}))
    }
}
