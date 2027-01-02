use super::*;
use crate::{
    ownership::{Change, Choice, Definition, GrantSnapshot, Incoming, Pair, Policy},
    projection::{self, Origin, PrivateStore},
    publication::{self, Publisher},
    workspace::Workspace,
};
use pathchord_sync_protocol::ssh::PublicKey;
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn metadata(change: &Value) -> Value {
    json!({"group_id":change["groupId"],"resource_id":change["resourceId"],"kind":change["kind"],"name":change["metadata"]["name"],
        "namespace":change["metadata"]["namespace"],"operation":change["operation"],"digest":change["digest"],"sensitive": change["kind"]=="Subscription" || change["content"].get("credentials").is_some() || (change["operation"]!="delete" && !projection::plain_update(Role::Ingress,&change["content"]) && change["kind"]!="DeviceGrant" && change["content"].get("requires").is_none()),"needs_private_binding":change["content"].get("requires").is_some()})
}

pub(super) fn read(db: &Connection, op: Op, body: &Value) -> Result<Value> {
    if op == Op::Status {
        let filter = body.get("source").map(|_| id(body, "source")).transpose()?;
        let mut stmt = db.prepare(
            "SELECT ns,epoch,mode FROM sync_bindings WHERE (?1 IS NULL OR ns=?1) ORDER BY ns",
        )?;
        let mut sources = vec![];
        for row in stmt.query_map([filter], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })? {
            let (ns, epoch, mode) = row?;
            let b = Binding::load(db, &ns)?;
            let outbox = b.outbox(db)?;
            let queue = outbox.queue();
            let deliveries:Vec<_>=queue.ids().map(|commit|json!({"commit_id":commit,
                "status":if outbox.lookup(commit).is_some(){"receipt_only".to_owned()}else{format!("{:?}",queue.status(commit).unwrap()).to_ascii_lowercase()}})).collect();
            let count: i64 =
                db.query_row("SELECT count(*) FROM sync_inbox WHERE ns=?", [&ns], |r| {
                    r.get(0)
                })?;
            let polling=db.query_row("SELECT status,last_success,next_attempt FROM sync_poll WHERE ns=? AND status IS NOT NULL",[&ns],|r| Ok(json!({"status":r.get::<_,String>(0)?,"last_success":r.get::<_,Option<i64>>(1)?,"next_attempt":r.get::<_,Option<i64>>(2)?}))).optional()?;
            let recovery: Option<String> = db
                .query_row(
                    "SELECT phase FROM sync_recovery_reviews WHERE ns=?",
                    [&ns],
                    |r| r.get(0),
                )
                .optional()?;
            sources.push(json!({"recovery":recovery,"sharing":credentials::permissions(db,&b.settings)?,"polling":polling,"source":ns,"origin":b.settings.origin,"direction":b.settings.direction,
                "epoch":epoch,"mode":mode,"staged":count,"deliveries":deliveries,"head":queue.head().revision,
                "uploads_paused":b.allow(db,Transfer::Payload).is_err()}));
        }
        let workspace = if db.table_exists(None, "workspace")? {
            db.query_row(
                "SELECT generation,active,restart,previous IS NOT NULL FROM workspace WHERE id=1",
                [],
                |r| {
                    Ok(json!({
                        "persisted":r.get::<_,i64>(0)?,
                        "active":r.get::<_,Option<i64>>(1)?,
                        "pending_restart":r.get::<_,Option<i64>>(2)?,
                        "recovering":r.get::<_,bool>(3)?,
                    }))
                },
            )?
        } else {
            Value::Null
        };
        return Ok(json!({"sources":sources,"workspace":workspace}));
    }
    let ns = id(body, "source")?;
    let b = Binding::load(db, ns)?;
    let catalog = Catalog::load(db)?;
    let mut stmt=db.prepare("SELECT record FROM sync_inbox WHERE ns=? AND epoch=? ORDER BY revision DESC,resource LIMIT 100")?;
    let mut changes = vec![];
    for row in stmt.query_map(params![ns, b.epoch], |r| r.get::<_, String>(0))? {
        let item: Value = serde_json::from_str(&row?)?;
        let change = &item["change"];
        let pair = Pair {
            namespace_id: ns.into(),
            resource_id: id(change, "resourceId")?.into(),
        };
        if body
            .get("resource_id")
            .is_some_and(|s| s != &pair.resource_id)
        {
            continue;
        }
        let link = catalog.association(&pair);
        let applied = link
            .and_then(|a| a.version.as_ref())
            .filter(|v| v.epoch == b.epoch)
            .map_or(0, |v| v.revision);
        if op == Op::Diff && item["revision"].as_u64().is_some_and(|rev| rev <= applied) {
            continue;
        }
        changes.push(json!({"change":metadata(change),"revision":item["revision"],"commit_id":item["commitId"],
            "applied":applied,"unlinked":catalog.is_unlinked(&pair),"truncated":item["truncated"]}));
    }
    Ok(json!({"source":ns,"items":changes}))
}
pub(super) fn trust(tx: &rusqlite::Transaction<'_>, ns: &str, body: &Value) -> Result<Value> {
    let owner = PublicKey::parse(field(body, "owner")?).map_err(|_| INVALID)?;
    if body["owner_fingerprint"] != owner.key_id() {
        return Err(REVIEW);
    }
    if tx.execute(
        "UPDATE sync_bindings SET owner=? WHERE ns=?",
        params![owner.as_str(), ns],
    )? != 1
    {
        return Err(STALE);
    }
    Ok(json!({"source":ns,"owner_fingerprint":owner.key_id(),"verified":false}))
}

fn workspace_result(version: i64, affected: usize) -> Value {
    json!({"workspace_generation":version,"affected":affected,"activation":"pending_reload"})
}

fn resource(body: &Value) -> Result<Key> {
    Ok(serde_json::from_value(body["resource"].clone())?)
}
pub(super) fn approved_group(db: &Connection, b: &Binding, body: &Value) -> Result<Vec<Value>> {
    let commit = id(body, "commit_id")?;
    let group = id(body, "group_id")?;
    let mut stmt=db.prepare("SELECT record FROM sync_inbox WHERE ns=? AND epoch=? AND json_extract(record,'$.commitId')=?
        AND json_extract(record,'$.change.groupId')=? ORDER BY rowid")?;
    let rows = stmt.query_map(
        params![b.settings.namespace_id, b.epoch, commit, group],
        |r| r.get::<_, String>(0),
    )?;
    let mut items = vec![];
    for row in rows {
        items.push(serde_json::from_str::<Value>(&row?)?)
    }
    if items.is_empty()
        || items.iter().any(|i| i["truncated"] != false)
        || items.last().is_none_or(|i| i["groupEnd"] != true)
    {
        return Err(REVIEW);
    }
    Ok(items)
}
fn incoming(b: &Binding, item: &Value) -> Result<Incoming> {
    let ns = &b.settings.namespace_id;
    Ok(Incoming {
        pair: Pair {
            namespace_id: ns.clone(),
            resource_id: id(&item["change"], "resourceId")?.into(),
        },
        version: Version {
            namespace_id: ns.clone(),
            epoch: b.epoch.clone(),
            revision: item["revision"].as_u64().ok_or(INVALID)?,
        },
        verified: None,
    })
}

impl Controller {
    pub(super) async fn local_action(
        &self,
        db: &mut Connection,
        source: &ConfigurationSource,
        op: Op,
        b: &Binding,
        body: &Value,
        review: Option<&Review>,
    ) -> Result<Value> {
        let ns = &b.settings.namespace_id;
        match op {
            Op::Sign => {
                b.allow(db, Transfer::Payload)?;
                let mut outbox = b.outbox(db)?;
                let cid = id(body, "commit_id")?;
                let mut signed = outbox.queue().commit(cid).ok_or(MISSING)?.clone();
                if pathchord_sync_protocol::merkle::commit_statement(&signed).as_ref()
                    != Some(&review.ok_or(STALE)?.detail["statement"])
                {
                    return Err(STALE);
                }
                let keys = body["keys"]
                    .as_array()
                    .filter(|k| !k.is_empty() && k.len() <= 32)
                    .ok_or(INVALID)?
                    .iter()
                    .map(|line| {
                        PublicKey::parse(line.as_str().ok_or(INVALID)?).map_err(|_| INVALID)
                    })
                    .collect::<Result<Vec<_>>>()?;
                let extra = body["signatures"]
                    .as_array()
                    .filter(|s| !s.is_empty())
                    .ok_or(INVALID)?;
                signed["signatures"]
                    .as_array_mut()
                    .ok_or(INVALID)?
                    .extend_from_slice(extra);
                outbox.attach(db, signed, &keys, &Default::default())?;
                return Ok(json!({"commit_id":cid,"attached":extra.len()}));
            }
            Op::Cancel => {
                let cid = id(body, "commit_id")?;
                b.outbox(db)?.cancel(db, cid)?;
                return Ok(json!({"commit_id":cid,"cancelled":true}));
            }
            Op::Export => {
                let key = resource(body)?;
                let catalog = Catalog::load(db)?;
                if !catalog.sources(&key).any(|p| p.namespace_id == *ns) {
                    return Err(MISSING);
                }
                let yaml = catalog.export_yaml(&key, |e| Some(e.definition.resource().clone()))?;
                return Ok(json!({"yaml":yaml}));
            }
            Op::Commit => return self.commit_yaml(db, b, source, body).await,
            _ => (),
        }
        Err(INVALID)
    }

    pub(super) async fn workspace_action(
        &self,
        db: &mut Connection,
        source: &ConfigurationSource,
        op: Op,
        b: &Binding,
        body: &Value,
        receipt: &Receipt<'_>,
    ) -> Result<Value> {
        let ns = &b.settings.namespace_id;
        let review = receipt.review.ok_or(STALE)?;
        let catalog = Catalog::load(db)?;
        let mut changes = vec![];
        let mut selected = credentials::selections(body)?;
        let mut bindings = BTreeMap::new();
        match op {
            Op::Localize => {
                let key = resource(body)?;
                if !catalog.sources(&key).any(|p| p.namespace_id == *ns) {
                    return Err(MISSING);
                }
                changes.push(Change::Localize(key))
            }
            Op::Detach => {
                if !(self.grants_clear)(ns) {
                    return Err(REVIEW);
                }
                let generation = review.detail["authorization_generation"]
                    .as_u64()
                    .ok_or(STALE)?;
                let grants = GrantSnapshot {
                    namespace_id: ns.clone(),
                    generation,
                    relations: BTreeSet::new(),
                };
                let preview = catalog.preview_detach(grants.clone(), Default::default())?;
                changes.push(preview.confirm(&grants)?)
            }
            Op::Review | Op::Link | Op::Restore | Op::Merge => {
                let items = approved_group(db, b, body)?;
                if review.detail["group_digest"] != hash(&json!(items))? {
                    return Err(STALE);
                }
                for item in items {
                    let change = &item["change"];
                    let incoming = incoming(b, &item)?;
                    let key = Key::from_resource(change)?;
                    if change["operation"] == "delete" {
                        if op != Op::Review || body["confirm_delete"] != true {
                            return Err(REVIEW);
                        }
                        changes.push(Change::Delete {
                            incoming,
                            key,
                            confirmed: true,
                        });
                        continue;
                    }
                    let definition = if let Some(slot) = selected.remove(&incoming.pair.resource_id)
                    {
                        let (definition, doc) =
                            credentials::materialize(b, change, &slot, &self.references)?;
                        if bindings.insert(key.clone(), doc).is_some() {
                            return Err(INVALID);
                        }
                        definition
                    } else if projection::plain_update(self.role, &change["content"]) {
                        Definition::projected(&change["content"], None)?
                    } else {
                        if op != Op::Review
                            || body["accept_sensitive"] != true
                            || self.slots.is_none()
                        {
                            return Err(REVIEW);
                        }
                        let policy = b.projection(self.role, "receive")?;
                        let staged = policy
                            .receive(&change["content"], None, &self.references)
                            .map_err(|_| REVIEW)?;
                        let document = staged
                            .materialize(
                                &mut credentials::Slots {
                                    controller: self,
                                    db,
                                },
                                || false,
                            )
                            .map_err(|_| REVIEW)?;
                        if bindings.insert(key.clone(), document).is_some() {
                            return Err(INVALID);
                        }
                        let identity = format!("{}:{}", ns, incoming.pair.resource_id);
                        Definition::projected(
                            &change["content"],
                            Some(credentials::binding(&identity)),
                        )?
                    };
                    if definition.key()? != key {
                        return Err(INVALID);
                    }
                    changes.push(match op {
                        Op::Link => Change::Link {
                            incoming,
                            definition,
                        },
                        Op::Merge => {
                            let merged = catalog.merge(&incoming, Some(&definition), |_| true)?;
                            Change::Edit {
                                key,
                                definition: merged.definition,
                            }
                        }
                        Op::Restore => Change::RestoreReviewed {
                            incoming,
                            definition,
                        },
                        _ => Change::Apply {
                            incoming,
                            definition,
                            choice: Choice::Automatic,
                            restore: change["operation"] == "restore",
                        },
                    })
                }
            }
            _ => return Err(INVALID),
        }
        if !selected.is_empty() {
            return Err(REVIEW);
        }
        let version = self
            .apply_changes(db, source, &changes, &review.stamp, Some(receipt), bindings)
            .await?;
        if op == Op::Detach {
            let saved = db.query_row(
                "SELECT result FROM sync_receipts WHERE actor=? AND request=?",
                params![receipt.actor, receipt.request_id],
                |r| r.get::<_, String>(0),
            )?;
            return self.finish_detach(
                db,
                receipt.actor,
                receipt.request_id,
                serde_json::from_str(&saved)?,
            );
        }
        Ok(workspace_result(version, changes.len()))
    }

    // The first transaction isolates the binding. Only the original actor's
    // authorized retry may finish an interrupted grant acknowledgement.
    pub(super) fn finish_detach(
        &self,
        db: &mut Connection,
        actor: &str,
        request_id: &str,
        mut saved: Value,
    ) -> Result<Value> {
        let Some(pending) = saved.as_object_mut().ok_or(STORE)?.remove("pending_detach") else {
            return Ok(saved);
        };
        let ns = id(&pending, "source")?;
        let decision_id = id(&pending, "decision")?;
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Catalog::finish_detach_in(&tx, ns, decision_id, |decision| {
            if (self.grants_clear)(ns)
                && (self.owners)().map(|v| v.1) == Some(decision.expected.generation)
            {
                Ok(())
            } else {
                Err(crate::ownership::Error::Stale)
            }
        })?;
        if tx.execute(
            "UPDATE sync_receipts SET result=? WHERE actor=? AND request=?",
            params![saved.to_string(), actor, request_id],
        )? != 1
        {
            return Err(STORE);
        }
        tx.commit()?;
        Ok(saved)
    }

    async fn apply_changes(
        &self,
        db: &mut Connection,
        source: &ConfigurationSource,
        changes: &[Change],
        stamp: &str,
        receipt: Option<&Receipt<'_>>,
        bindings: BTreeMap<Key, Value>,
    ) -> Result<i64> {
        let current = generation(db)?;
        let mut w = Workspace::open(db, source, self.role, None)?;
        let generation = w.generations()?.persisted;
        let mut bound = w.bound_resources()?;
        bound.extend(bindings);
        let published = w
            .apply_fenced(
                generation,
                changes,
                &Policy::default(),
                |key, e| {
                    if e.definition.binding().is_some() {
                        return bound.get(key).cloned();
                    }
                    Some(e.definition.resource().clone())
                },
                |files| {
                    (self.owners)()
                        .and_then(|owners| persisted_stamp(files, owners, current, generation).ok())
                        .as_deref()
                        == Some(stamp)
                },
                |tx, version| {
                    tx.execute("DELETE FROM sync_slot_journal", [])?;
                    if let Some(receipt) = receipt {
                        let mut result = workspace_result(version, changes.len());
                        if let [Change::Detach(request)] = changes {
                            let decision = request.decision();
                            let ns = &decision.expected.namespace_id;
                            result["pending_detach"] =
                                json!({"source":ns,"decision":decision.request_id});
                            if tx.execute("DELETE FROM sync_bindings WHERE ns=?", [ns])? != 1 {
                                return Err(crate::workspace::Error::Recovery);
                            }
                        }
                        if !receipt.record(tx, &result)? {
                            return Err(crate::workspace::Error::Recovery);
                        }
                    }
                    Ok(true)
                },
            )
            .await?;
        Ok(published.generation)
    }

    pub(super) async fn apply_reviewed(
        &self,
        db: &mut Connection,
        b: &Binding,
        source: &ConfigurationSource,
        items: &[Value],
    ) -> Result<usize> {
        // Never infer approval from a server mode or the presence of a
        // signature. Replay only exact previously approved groups.
        let mut ops = vec![];
        let catalog = Catalog::load(db)?;
        for item in items {
            let change = &item["change"];
            if change["operation"] == "delete" || item["truncated"] != false {
                continue;
            }
            let incoming = incoming(b, item)?;
            let Some(link) = catalog.association(&incoming.pair) else {
                continue;
            };
            if catalog.is_unlinked(&incoming.pair)
                || link.version.as_ref() != Some(&incoming.version)
            {
                continue;
            }
            if let Some(base) = &link.base
                && base.resource() == &change["content"]["resource"]
            {
                ops.push(Change::Apply {
                    incoming,
                    definition: base.clone(),
                    choice: Choice::Automatic,
                    restore: false,
                });
            }
        }
        if !ops.is_empty() {
            let stamp = self.stamp(db, source, generation(db)?).await?;
            self.apply_changes(db, source, &ops, &stamp, None, BTreeMap::new())
                .await?;
        }
        Ok(ops.len())
    }

    async fn commit_yaml(
        &self,
        db: &mut Connection,
        b: &Binding,
        source: &ConfigurationSource,
        body: &Value,
    ) -> Result<Value> {
        b.allow(db, Transfer::Payload)?;
        let src = Source::new(b.settings.clone())?;
        let projection = b.projection(self.role, "send")?;
        let keys: Vec<Key> = serde_json::from_value(body["resources"].clone())?;
        let current = Workspace::open(db, source, self.role, None)?.load().await?;
        let _guard = if source.is_directory() {
            Some(SourceTransaction::begin(source.path().to_owned()).await?)
        } else {
            None
        };
        let live = source.load_unlocked().await?;
        if source.is_directory() && !live.documents.iter().all(|s| current.documents.contains(s)) {
            return Err(STALE);
        }
        let mut users = vec![];
        let catalog = Catalog::load(db)?;
        for text in &current.documents {
            for doc in pathchord_policy::resource_objects(text).map_err(|_| INVALID)? {
                let value = serde_json::to_value(doc)?;
                let key = Key::from_resource(&value)?;
                if keys.contains(&key) && catalog.entry(&key).is_none() {
                    let projected = projection
                        .project(Origin::Declaration, &value, &self.references)
                        .map_err(|_| REVIEW)?;
                    let content = projected.content(&projection).map_err(|_| REVIEW)?;
                    let binding = if content["requires"] == json!(["spec.credentialsRef"])
                        && key.kind == "TransitProxy"
                    {
                        let slot = field(&value["spec"], "credentialsRef")?;
                        self.references.resolve(slot).ok_or(REVIEW)?;
                        Some(credentials::binding(slot))
                    } else if content.get("credentials").is_some() {
                        let slot = if key.kind == "Subscription" {
                            field(&value["spec"]["source"], "credentialsRef")?
                        } else {
                            field(&value["spec"], "credentialsRef")?
                        };
                        Some(credentials::binding(slot))
                    } else {
                        None
                    };
                    users.push(Change::User(Definition::projected(content, binding)?));
                }
            }
        }
        let tx = db.transaction()?;
        if !users.is_empty() {
            Catalog::apply_in(&tx, &users, &Policy::default(), |_| true)?;
        }
        let scan =
            publication::Scan::observe(&tx, self.role, &current.documents).map_err(|_| INVALID)?;
        tx.commit()?;
        let items: Vec<_> = keys
            .iter()
            .map(|key| publication::Item {
                key,
                release: publication::Release::Commit,
                parent: None,
            })
            .collect();
        let group = publication::Group {
            scan: &scan,
            live: &current.documents,
            epoch: &b.epoch,
            items: &items,
        };
        let mut publisher = Publisher::new(self.role, &src);
        for class in b.approved("send") {
            publisher.enable(class, |_| true);
        }
        let draft = publisher
            .commit(db, group, &self.references)
            .map_err(|_| REVIEW)?;
        Ok(
            json!({"commit_id":draft.commit["commitId"],"schedule_push":draft.schedule_push,"signed":false}),
        )
    }
}
