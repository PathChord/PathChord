//! Recovery choices are bound to a local actor and a generation-stamped preview.
use super::*;

pub(super) fn interactive(body: &Value) -> bool {
    matches!(
        body["action"].as_str(),
        Some("inspect" | "resume" | "defer" | "confirm")
    )
}

impl Controller {
    pub(super) async fn recovery_preview(
        &self,
        db: &Connection,
        b: &Binding,
        input: &Value,
    ) -> Result<Value> {
        let ns = &b.settings.namespace_id;
        if input
            .as_object()
            .ok_or(INVALID)?
            .keys()
            .any(|key| !matches!(key.as_str(), "source" | "action" | "page" | "preview_id"))
        {
            return Err(INVALID);
        }
        let previous = b.outbox(db)?.queue().head().clone();
        let state: Option<String> = db
            .query_row(
                "SELECT phase FROM sync_recovery_reviews WHERE ns=?",
                [ns],
                |r| r.get(0),
            )
            .optional()?;
        let queue = b.outbox(db)?;
        let held = queue
            .queue()
            .ids()
            .filter(|id| {
                !matches!(
                    queue.queue().status(id),
                    Some(
                        pathchord_sync_protocol::offline::Status::Published
                            | pathchord_sync_protocol::offline::Status::Cancelled
                    )
                )
            })
            .count();
        let mut detail = json!({"source":ns,"origin":b.settings.origin,"previous":previous,"phase":state.unwrap_or_else(||"inspect".into()),"held":held,"uploads_paused":true});
        detail["plan_digest"] = json!(hash(&detail)?);
        Ok(detail)
    }
    pub(super) async fn recovery_decision(
        &self,
        db: &mut Connection,
        b: &Binding,
        body: &Value,
        detail: &Value,
        receipt: &Receipt<'_>,
    ) -> Result<Value> {
        if self.recovery_preview(db, b, body).await? != *detail {
            return Err(STALE);
        }
        if body["action"] != "defer" {
            return Err(REVIEW);
        }
        let ns = &b.settings.namespace_id;
        let tx = db.transaction()?;
        if tx.execute("UPDATE sync_destinations SET state='recovery',generation=generation+1 WHERE ns=? AND epoch=? AND state IN ('active','recovery')",params![ns,b.epoch])?!=1{return Err(REVIEW)}
        tx.execute(
            "INSERT OR REPLACE INTO sync_recovery_reviews VALUES(?,?,?,?,'deferred')",
            params![
                ns,
                receipt.actor,
                field(detail, "plan_digest")?,
                detail.to_string()
            ],
        )?;
        let result = json!({"source":ns,"phase":"deferred","uploads_paused":true});
        receipt.commit(tx, &result)?;
        Ok(result)
    }
}
