//! Manual review of one staged public directory entry. A configuration
//! approval never implicitly enrolls a peer, even in the same atomic group.
use super::*;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use pathchord_peer_trust::{Action, Approved, Entry, Role as PeerRole};
use std::{future::Future, pin::Pin};

type Apply = dyn Fn(u64, Approved, String, String) -> Pin<Box<dyn Future<Output = Option<u64>> + Send>>
    + Send
    + Sync;
pub(super) struct Owner {
    target: String,
    apply: Box<Apply>,
}

impl Controller {
    /// The role owns the final generation check and all permanent denials.
    pub fn with_peer_owner<F, Fut>(mut self, target: String, apply: F) -> Self
    where
        F: Fn(u64, Approved, String, String) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Option<u64>> + Send + 'static,
    {
        self.peer = Some(Arc::new(Owner {
            target,
            apply: Box::new(move |n, a, actor, id| Box::pin(apply(n, a, actor, id))),
        }));
        self
    }

    pub(super) fn peer_preview(
        &self,
        db: &Connection,
        b: &Binding,
        items: &[Value],
    ) -> Result<(Value, Entry)> {
        let owner = self.peer.as_ref().ok_or(DENIED)?;
        let [item] = items else { return Err(REVIEW) };
        let src = Source::new(b.settings.clone())?;
        let role = match self.role {
            Role::Ingress => PeerRole::Egress,
            Role::Egress => PeerRole::Ingress,
        };
        let binding = crate::directory::Binding {
            source: &src,
            target: &owner.target,
            role,
        };
        let (name, entry) = binding.inspect(item, &b.epoch).map_err(|_| REVIEW)?;
        if entry.action != Action::Add {
            return Err(REVIEW);
        }
        let ns = &b.settings.namespace_id;
        let latest: i64 = db.query_row(
            "SELECT MAX(revision) FROM sync_inbox WHERE ns=? AND epoch=? AND resource=?",
            params![ns, b.epoch, id(&item["change"], "resourceId")?],
            |r| r.get(0),
        )?;
        if entry.revision != latest as u64 {
            return Err(STALE);
        }
        let key = URL_SAFE_NO_PAD.encode(entry.fingerprint);
        let raw: String =
            db.query_row("SELECT pages FROM sync_directory WHERE ns=?", [ns], |r| {
                r.get(0)
            })?;
        let directory: Vec<Value> = serde_json::from_str(&raw)?;
        let mut seen = 0;
        for page in &directory {
            if page["namespaceId"] != *ns || page["epoch"] != b.epoch {
                return Err(STALE);
            }
            for revoked in page["items"].as_array().ok_or(STALE)? {
                if field(revoked, "fingerprint")? == key {
                    return Err(DENIED);
                }
                seen += 1;
            }
        }
        if directory.is_empty()
            || directory
                .iter()
                .any(|page| page["directoryVersion"] != seen)
        {
            return Err(STALE);
        }
        let detail = json!({"name":name,"peer":entry.peer,"target":entry.target,"fingerprint":key,
            "expires_at_ms":entry.expires_at_ms,"revision":entry.revision,"role":entry.role});
        Ok((detail, entry))
    }

    pub(super) async fn approve_peer(
        &self,
        db: &mut Connection,
        b: &Binding,
        body: &Value,
        receipt: &Receipt<'_>,
    ) -> Result<Value> {
        let review = receipt.review.ok_or(STALE)?;
        let items = local::approved_group(db, b, body)?;
        let (detail, entry) = self.peer_preview(db, b, &items)?;
        if review.detail["identity"] != detail
            || review.detail["group_digest"] != hash(&json!(items))?
        {
            return Err(STALE);
        }
        let generation = review.detail["authorization_generation"]
            .as_u64()
            .ok_or(STALE)?;
        let approved = entry
            .confirm(entry.preview().map_err(|_| REVIEW)?)
            .map_err(|_| REVIEW)?;
        let owner = self.peer.as_ref().ok_or(DENIED)?;
        let applied = (owner.apply)(
            generation,
            approved,
            receipt.actor.into(),
            receipt.request_id.into(),
        )
        .await
        .ok_or(STALE)?;
        let result = json!({"source":b.settings.namespace_id,"peer":entry.peer,"authorization_generation":applied});
        receipt.commit(db.transaction()?, &result)?;
        Ok(result)
    }
}
