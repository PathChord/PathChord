//! Recovery choices are bound to a local actor and a generation-stamped preview.
use super::remote::Call;
use super::*;
use crate::source::Read;
use pathchord_sync_protocol::recovery::TrustStore;
fn epoch_status(
    previous: &Version,
    epoch: &str,
    record: &Value,
    mode: &str,
    trust: Option<&TrustStore>,
) -> Result<&'static str> {
    let candidate: Version = serde_json::from_value(record["candidate"].clone())?;
    let statement = &record["statement"];
    let transition = &statement["transition"];
    let covered = transition["covered"].as_array().ok_or(INVALID)?;
    if candidate.namespace_id != previous.namespace_id
        || candidate.epoch != epoch
        || statement["epoch"] != epoch
        || statement["namespaceId"] != previous.namespace_id
        || transition["previousEpoch"] != previous.epoch
        || transition["incomplete"] != true
        || !digest_string(&transition["decisionDigest"])
        || transition["revision"] != candidate.revision
        || candidate.revision >= 1 << 53
        || candidate.revision == 0
        || covered.iter().filter_map(|v| v["revision"].as_u64()).max()
            != Some(candidate.revision - 1)
        || !covered.iter().any(|v| {
            v["revision"] == transition["previousRevision"]
                && &v["digest"]
                    == if mode == "signed" {
                        &transition["previousCheckpoint"]
                    } else {
                        &transition["previousDigest"]
                    }
        })
    {
        return Ok("missing_history");
    }
    if previous.revision > 0 && !covered.iter().any(|h| h["revision"] == previous.revision) {
        return Ok("uncovered_head");
    }
    if mode == "signed" {
        let Some(anchor) = trust else {
            return Ok("verify_signed_history");
        };
        let cp = &record["checkpoint"];
        if cp["epoch"] != epoch
            || cp["namespaceId"] != previous.namespace_id
            || cp["revision"] != candidate.revision
            || cp["root"] != statement["root"]
            || cp["commitId"] != statement["commitId"]
            || cp["parentDigest"] != transition["previousCheckpoint"]
        {
            return Ok("missing_history");
        }
        let mut message = cp.clone();
        message.as_object_mut().ok_or(INVALID)?.remove("signatures");
        if anchor.trust().roots().is_none()
            || anchor.trust().epoch() != epoch
            || !anchor.trust().head().is_some_and(|h| {
                h.revision == candidate.revision
                    && Some(h.digest) == recovery::commitment(&message).ok()
            })
            || anchor.incident().is_some()
        {
            return Ok("verify_signed_history");
        }
    } else if mode != "unsigned"
        || !record["checkpoint"].is_null()
        || !transition["previousCheckpoint"].is_null()
        || record["signatures"] != json!([])
    {
        return Ok("missing_history");
    }
    Ok("review_epoch")
}
fn digest_string(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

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
        let page = input
            .get("page")
            .map_or(Some(0), Value::as_u64)
            .filter(|n| *n <= 10000)
            .ok_or(INVALID)?;
        let trust = TrustStore::open(
            &self.data.join(format!("trust-{ns}.sqlite")),
            &b.settings.origin,
            ns,
        )
        .ok();
        detail["local_denials"] = json!(trust.as_ref().map(|t| t.denials()));
        let unresolved: i64 = db.query_row(
            "SELECT COUNT(*) FROM sync_salvage WHERE ns=? AND confirmed=0",
            [ns],
            |r| r.get(0),
        )?;
        detail["unresolved_mappings"] = json!(unresolved);
        let remote = self.remote.call(b, Call::Get(Read::Manifest, None)).await;
        detail["decision"] = json!("offline");
        if let Ok(doc) = remote {
            let manifest = doc.body;
            if manifest["namespaceId"] != *ns {
                return Err(STALE);
            }
            let epoch = id(&manifest, "epoch")?;
            detail["proposed_epoch"] = json!(epoch);
            detail["manifest_digest"] = json!(hash(&manifest)?);
            if manifest["frozen"] == true {
                detail["decision"] = json!("enroll_new_uuid");
            } else if manifest["frozen"] != false || manifest["mode"] != b.mode {
                detail["decision"] = json!("verify_root");
            } else if epoch != b.epoch {
                let proposal = self
                    .remote
                    .call(b, Call::Get(Read::Epoch, Some(epoch)))
                    .await?
                    .body;
                let status = epoch_status(&previous, epoch, &proposal, &b.mode, trust.as_ref())?;
                detail["decision"] = json!(if unresolved > 0 {
                    "resolve_mappings"
                } else {
                    status
                });
                detail["proposed"] = proposal["candidate"].clone();
                detail["evidence_digest"] = json!(hash(&proposal)?);
                detail["decision_digest"] =
                    proposal["statement"]["transition"]["decisionDigest"].clone();
                detail["checkpoint"] = if b.mode == "signed" {
                    let mut cp = proposal["checkpoint"].clone();
                    cp.as_object_mut().ok_or(INVALID)?.remove("signatures");
                    json!(hash(&cp)?)
                } else {
                    Value::Null
                };
                let candidate = Binding {
                    settings: b.settings.clone(),
                    epoch: epoch.to_owned(),
                    mode: b.mode.clone(),
                    token: b.token.clone(),
                    sharing: vec![],
                };
                let denials = self.pages(&candidate, Read::Revocations).await?;
                detail["denial_digest"] = json!(hash(&json!(denials))?);
                detail["denial_count"] = json!(
                    denials
                        .iter()
                        .filter_map(|v| v["items"].as_array())
                        .map(Vec::len)
                        .sum::<usize>()
                );
                let changes = self.pages(&candidate, Read::Changes).await?;
                let all = changes
                    .iter()
                    .flat_map(|p| p["items"].as_array().into_iter().flatten())
                    .map(|v| local::metadata(&v["change"]))
                    .collect::<Vec<_>>();
                detail["inventory_digest"] = json!(hash(&json!(all))?);
                detail["total"] = json!(all.len());
                detail["changes"] = json!(
                    all.into_iter()
                        .skip(page as usize * 32)
                        .take(32)
                        .collect::<Vec<_>>()
                );
                if self
                    .remote
                    .call(b, Call::Get(Read::Manifest, None))
                    .await?
                    .body
                    != manifest
                {
                    return Err(STALE);
                }
            } else if b.mode == "signed" {
                detail["decision"] = json!("verify_root");
                if let Ok(genesis) = self.remote.call(b, Call::Get(Read::Genesis, None)).await {
                    let view = genesis.body;
                    if view["receipt"]["namespaceId"] == *ns
                        && digest_string(&view["receipt"]["digest"])
                        && view["receipt"]["digest"] != view["observedDigest"]
                    {
                        detail["decision"] = json!("restore_original_genesis");
                        detail["original_digest"] = view["receipt"]["digest"].clone();
                    }
                }
            } else {
                detail["decision"] = json!("review_current")
            }
        }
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
        if body["action"] == "confirm" {
            return confirm(db, b, detail, receipt);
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

// Trust verification is an independent prerequisite. All remaining owners
// share this SQLite transaction, including the actor's idempotent receipt.
fn confirm(
    db: &mut Connection,
    b: &Binding,
    detail: &Value,
    receipt: &Receipt<'_>,
) -> Result<Value> {
    let ns = &b.settings.namespace_id;
    let tx = db.transaction()?;
    let decision = field(detail, "decision")?;
    let plan = field(detail, "plan_digest")?;
    if decision == "review_current" {
        if tx.execute("UPDATE sync_destinations SET state='active',generation=generation+1 WHERE ns=? AND epoch=? AND state='recovery'",params![ns,b.epoch])?!=1{return Err(REVIEW)}
    } else if decision == "review_epoch" {
        let head: Version = serde_json::from_value(detail["proposed"].clone())?;
        if head.namespace_id != *ns
            || !valid_id(&head.epoch)
            || head.epoch == b.epoch
            || head.revision == 0
        {
            return Err(REVIEW);
        }
        if tx.execute("UPDATE sync_destinations SET state='active',epoch=?,floor=?,generation=generation+1 WHERE ns=? AND epoch=? AND state IN ('active','recovery')",params![head.epoch,head.revision as i64,ns,b.epoch])?!=1{return Err(REVIEW)}
        if Catalog::load(&tx)?.pinned_epoch(ns).is_some() {
            Catalog::apply_in(
                &tx,
                &[crate::ownership::Change::SwitchEpoch {
                    namespace_id: ns.clone(),
                    previous: b.epoch.clone(),
                    next: head.epoch.clone(),
                }],
                &Default::default(),
                |_| true,
            )?;
        }
        if tx.execute(
            "UPDATE sync_bindings SET epoch=?,baseline=NULL WHERE ns=? AND epoch=?",
            params![head.epoch, ns, b.epoch],
        )? != 1
        {
            return Err(STALE);
        }
        // Old outboxes remain keyed by their original Epoch. Never re-enqueue them.
        Outbox::create_in(
            &tx,
            Snapshot {
                head,
                checkpoint: detail["checkpoint"].as_str().map(str::to_owned),
                resources: Default::default(),
            },
        )?;
        tx.execute("DELETE FROM sync_inbox WHERE ns=?", [ns])?;
        tx.execute("DELETE FROM sync_poll WHERE ns=?", [ns])?;
        tx.execute("DELETE FROM sync_directory WHERE ns=?", [ns])?;
        tx.execute("DELETE FROM sync_sharing WHERE ns=?", [ns])?;
    } else {
        return Err(REVIEW);
    }
    tx.execute(
        "INSERT OR REPLACE INTO sync_recovery_reviews VALUES(?,?,?,?,'confirmed')",
        params![ns, receipt.actor, plan, detail.to_string()],
    )?;
    let result = json!({"source":ns,"phase":"confirmed","previous_epoch":b.epoch,"epoch":detail["proposed_epoch"],"held":detail["held"],"refresh_required":true});
    receipt.commit(tx, &result)?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn missing_heads_or_unverified_signatures_block_confirmation() {
        let v = Version {
            namespace_id: "test".into(),
            epoch: "a".into(),
            revision: 1,
        };
        let mut r = json!({"candidate":{"namespaceId":"test","epoch":"b","revision":2},"statement":{"namespaceId":"test","epoch":"b","transition":{"previousEpoch":"a","previousRevision":1,"previousDigest":"11".repeat(32),"revision":2,"incomplete":true,"decisionDigest":"22".repeat(32),"covered":[{"revision":1,"digest":"11".repeat(32)}]}},"checkpoint":null,"signatures":[]});
        assert_eq!(
            epoch_status(&v, "b", &r, "unsigned", None).unwrap(),
            "review_epoch"
        );
        r["statement"]["transition"]["previousCheckpoint"] = json!("11".repeat(32));
        assert_eq!(
            epoch_status(&v, "b", &r, "signed", None).unwrap(),
            "verify_signed_history"
        );
        r["statement"]["transition"]["covered"] = json!([]);
        assert_eq!(
            epoch_status(&v, "b", &r, "signed", None).unwrap(),
            "missing_history"
        );
    }
}
