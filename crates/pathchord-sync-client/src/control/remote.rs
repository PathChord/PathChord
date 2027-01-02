use super::*;
use crate::source::{Document, Network, Read, Trigger};
use pathchord_sync_protocol::{merkle::commit_statement, offline::ResourceHead, ssh::PublicKey};
use std::{collections::HashMap, time::Duration};

pub(super) struct Download {
    pub mode: String,
    pub directory: String,
    pub records: Vec<Value>,
}

pub(super) struct Binding {
    pub sharing: Vec<credentials::Sharing>,
    pub settings: Settings,
    pub token: Zeroizing<String>,
    pub epoch: String,
    pub mode: String,
}
impl Binding {
    pub fn load(db: &Connection, ns: &str) -> Result<Self> {
        let (settings, token, epoch, mode): (String, String, String, String) = db
            .query_row(
                "SELECT settings,token,epoch,mode FROM sync_bindings WHERE ns=?",
                [ns],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?
            .ok_or(MISSING)?;
        let settings: Settings = serde_json::from_str(&settings)?;
        if settings.namespace_id != ns || !valid_id(&epoch) {
            return Err(STORE);
        }
        Ok(Self {
            sharing: credentials::permissions(db, &settings)?,
            settings,
            token: Zeroizing::new(token),
            epoch,
            mode,
        })
    }
    pub fn allow(&self, db: &Connection, transfer: Transfer) -> Result<()> {
        Ok(recovery::authorize(
            db,
            &self.settings,
            &self.epoch,
            &self.token,
            transfer,
        )?)
    }
    pub fn outbox(&self, db: &Connection) -> Result<Outbox> {
        Ok(Outbox::open(db, &self.settings.namespace_id, &self.epoch)?)
    }
}
pub(super) enum Call<'a> {
    Get(Read, Option<&'a str>),
    Post(&'a str, &'a Value, &'a str, Option<&'a str>),
    Receipt(&'a crate::outbox::Lookup),
}
#[async_trait::async_trait]
pub(super) trait Remote: Send + Sync {
    async fn call(&self, binding: &Binding, call: Call<'_>) -> Result<Document>;
}
pub(super) struct Endpoint;
#[async_trait::async_trait]
impl Remote for Endpoint {
    async fn call(&self, b: &Binding, call: Call<'_>) -> Result<Document> {
        let mut src = Source::new(b.settings.clone())?;
        let trigger = match call {
            Call::Get(Read::Changes, _) => Trigger::Pull,
            Call::Get(Read::Candidate, _) | Call::Post("commits", ..) => Trigger::Push,
            _ => Trigger::Check,
        };
        let attempt = src.begin(trigger, Duration::ZERO)?;
        let transport = attempt.transport(&Network::default(), None)?;
        Ok(match call {
            Call::Get(view, cursor) => transport.read(&b.token, view, cursor).await?,
            Call::Post(op, data, key, tag) => {
                transport
                    .submit((op != "redeem").then_some(&b.token), op, data, key, tag)
                    .await?
            }
            Call::Receipt(lookup) => transport.receipt(&b.token, lookup).await?,
        })
    }
}

pub(super) fn registration(body: &Value, join: bool) -> Result<Binding> {
    let inv = &body["invitation"];
    let settings = if join && body.get("settings").is_none() {
        json!({"namespaceId":inv["namespaceId"],"origin":inv["origin"],"direction":"manual"})
    } else {
        body["settings"].clone()
    };
    let settings = Source::new(serde_json::from_value(settings)?)?
        .settings()
        .clone();
    if body
        .get("source")
        .is_some_and(|ns| ns != &settings.namespace_id)
    {
        return Err(INVALID);
    }
    let mut binding = Binding {
        sharing: vec![],
        settings,
        token: Zeroizing::new(String::new()),
        epoch: String::new(),
        mode: String::new(),
    };
    if join {
        if inv["kind"] != "pathchord-sync-invitation"
            || inv["version"] != 1
            || inv["namespaceId"] != binding.settings.namespace_id
            || inv["origin"] != binding.settings.origin
            || !secret(field(inv, "secret")?)
        {
            return Err(INVALID);
        }
        id(inv, "invitationId")?;
        binding.epoch = id(inv, "epoch")?.into();
        if !inv["baseline"].is_null() {
            let v = &inv["baseline"]["version"];
            if v["namespaceId"] != binding.settings.namespace_id
                || v["epoch"] != binding.epoch
                || v["revision"]
                    .as_u64()
                    .is_none_or(|r| r == 0 || r >= 1 << 53)
                || !digest_string(&inv["baseline"]["checkpointDigest"])
            {
                return Err(INVALID);
            }
        }
    } else {
        let token = field(body, "token")?;
        if !secret(token) {
            return Err(INVALID);
        }
        binding.token = Zeroizing::new(token.into());
    }
    Ok(binding)
}
fn secret(s: &str) -> bool {
    (43..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
fn digest_string(v: &Value) -> bool {
    v.as_str().is_some_and(|s| {
        s.len() == 64
            && s.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

impl Controller {
    pub(super) async fn configure(
        &self,
        db: &mut Connection,
        op: Op,
        body: &Value,
        key: &str,
    ) -> Result<Value> {
        let join = op == Op::Join;
        let mut b = registration(body, join)?;
        let ns = b.settings.namespace_id.clone();
        let exists: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sync_bindings WHERE ns=?)",
            [&ns],
            |r| r.get(0),
        )?;
        if exists {
            return Err(STALE);
        }
        if join {
            let inv = &body["invitation"];
            let payload =
                json!({"namespaceId":ns,"invitationId":inv["invitationId"],"secret":inv["secret"]});
            let issued = self
                .remote
                .call(&b, Call::Post("redeem", &payload, key, None))
                .await?;
            let token = field(&issued.body, "token")?;
            if !secret(token) {
                return Err(INVALID);
            }
            b.token = Zeroizing::new(token.into());
        }
        let manifest = self
            .remote
            .call(&b, Call::Get(Read::Manifest, None))
            .await?
            .body;
        if manifest["namespaceId"] != ns
            || join && manifest["epoch"] != b.epoch
            || manifest["frozen"] != false
        {
            return Err(STALE);
        }
        let epoch = id(&manifest, "epoch")?;
        let mode = field(&manifest, "mode")?;
        if !matches!(mode, "signed" | "unsigned") {
            return Err(INVALID);
        }
        let baseline = &body["invitation"]["baseline"];
        let tx = db.transaction()?;
        recovery::bind(&tx, &b.settings, epoch, &b.token)?;
        tx.execute(
            "INSERT INTO sync_bindings(ns,settings,epoch,token,baseline,mode) VALUES(?,?,?,?,?,?)",
            params![
                ns,
                serde_json::to_string(&b.settings)?,
                epoch,
                b.token.as_str(),
                serde_json::to_string(baseline)?,
                mode
            ],
        )?;
        let base = Snapshot {
            head: Version {
                namespace_id: ns.clone(),
                epoch: epoch.into(),
                revision: 0,
            },
            checkpoint: None,
            resources: HashMap::new(),
        };
        Outbox::create_in(&tx, base)?;
        tx.commit()?;
        Ok(
            json!({"source":ns,"epoch":epoch,"mode":mode,"baseline_pending":!baseline.is_null(),"trusted":false}),
        )
    }
    pub(super) async fn invite(
        &self,
        db: &Connection,
        b: &Binding,
        body: &Value,
        key: &str,
    ) -> Result<Value> {
        b.allow(db, Transfer::Payload)?;
        let data = json!({"grant":body["grant"],"expiresAt":body["expires_at"]});
        let issued = self
            .remote
            .call(b, Call::Post("invitations", &data, key, None))
            .await?
            .body;
        let info = &issued["info"];
        let invitation_id = id(info, "invitationId")?;
        if !secret(field(&issued, "secret")?) {
            return Err(INVALID);
        }
        let baseline: Option<String> = db.query_row(
            "SELECT baseline FROM sync_bindings WHERE ns=?",
            [&b.settings.namespace_id],
            |r| r.get(0),
        )?;
        let baseline: Value = serde_json::from_str(baseline.as_deref().unwrap_or("null"))?;
        Ok(
            json!({"invitation":{"kind":"pathchord-sync-invitation","version":1,"origin":b.settings.origin,
        "namespaceId":b.settings.namespace_id,"epoch":b.epoch,"invitationId":invitation_id,
        "expiresAt":info["request"]["expiresAt"],"grant":info["request"]["grant"],"secret":issued["secret"],
        "baseline":baseline,"verification":if baseline.is_null(){"unverified"}else{"confirm-locally"}}}),
        )
    }
    pub(super) async fn pages(&self, b: &Binding, view: Read) -> Result<Vec<Value>> {
        let mut result = Vec::new();
        let mut cursor = None;
        let mut seen = std::collections::BTreeSet::new();
        let mut budget = 64 * 1024 * 1024usize;
        loop {
            let page = self
                .remote
                .call(b, Call::Get(view, cursor.as_deref()))
                .await?
                .body;
            if page["epoch"] != b.epoch || page["namespaceId"] != b.settings.namespace_id {
                return Err(STALE);
            }
            budget = budget
                .checked_sub(serde_json::to_vec(&page)?.len())
                .ok_or(INVALID)?;
            cursor = match page.get("nextCursor") {
                Some(Value::Null) => None,
                Some(Value::String(s)) if !s.is_empty() && seen.insert(s.clone()) => {
                    Some(s.clone())
                }
                _ => return Err(INVALID),
            };
            result.push(page);
            if cursor.is_none() {
                return Ok(result);
            }
        }
    }
}

fn canonical_key(value: &Value) -> Result<PublicKey> {
    let raw = value.as_str().ok_or(INVALID)?;
    let public = PublicKey::parse(raw).map_err(|_| INVALID)?;
    if public.as_str() != raw {
        return Err(INVALID);
    }
    Ok(public)
}

fn unsigned(body: &Value) -> Result<Value> {
    let mut v = body.clone();
    for name in ["commit", "checkpoint"] {
        v.get_mut(name)
            .and_then(Value::as_object_mut)
            .ok_or(INVALID)?
            .insert("signatures".into(), json!([]));
    }
    Ok(v)
}

impl Controller {
    async fn admin(&self, b: &Binding) -> Result<()> {
        let access = self
            .remote
            .call(b, Call::Get(Read::Access, None))
            .await?
            .body;
        if access["fullAdmin"] != true
            || access["grant"]["permission"] != "admin"
            || access["grant"].get("scope").is_some()
        {
            return Err(DENIED);
        }
        Ok(())
    }
    async fn genesis(&self, b: &Binding, input: &Value, commit_id: String) -> Result<Value> {
        self.admin(b).await?;
        let owner = canonical_key(&input["owner"])?;
        let recovery = if input["recovery_key"].is_null() {
            None
        } else {
            Some(canonical_key(&input["recovery_key"])?)
        };
        if recovery.as_ref() == Some(&owner) {
            return Err(INVALID);
        }
        let candidate = self
            .remote
            .call(b, Call::Get(Read::Candidate, None))
            .await?;
        let c = &candidate.body;
        if c["mode"] != "unsigned"
            || c["candidate"]["epoch"] != b.epoch
            || c["candidate"]["namespaceId"] != b.settings.namespace_id
        {
            return Err(STALE);
        }
        let dir = self
            .remote
            .call(b, Call::Get(Read::Revocations, None))
            .await?
            .body;
        if dir["epoch"] != b.epoch
            || !digest_string(&dir["directoryDigest"])
            || dir["directoryVersion"].as_u64().is_none()
        {
            return Err(STALE);
        }
        let authority =
            json!({"owner":owner.as_str(),"recoveryKey":recovery.as_ref().map(PublicKey::as_str)});
        let mut genesis = authority.clone();
        genesis["previous"] = c["head"].clone();
        let commit = json!({"namespaceId":b.settings.namespace_id,"epoch":b.epoch,"commitId":commit_id,
          "changes":[],"genesis":genesis,"signatures":[]});
        let statement = commit_statement(&commit).ok_or(INVALID)?;
        let checkpoint = json!({"namespaceId":b.settings.namespace_id,"epoch":b.epoch,"revision":c["candidate"]["revision"],
        "commitId":commit_id,"root":statement["root"],"parentDigest":null,"genesis":genesis,"stateDigest":hash(&json!({}))?,
        "authorityDigest":hash(&authority)?,"revocationVersion":dir["directoryVersion"],"revocationDigest":dir["directoryDigest"],"signatures":[]});
        Ok(
            json!({"validator":candidate.etag.ok_or(STALE)?,"owner_fingerprint":owner.key_id(),
        "recovery_fingerprint":recovery.map(|k|k.key_id()),"endorses_existing_resources":false,
        "publication":{"operation":"genesis","candidate":c["candidate"],"commit":commit,"checkpoint":checkpoint}}),
        )
    }
    pub(super) async fn preview(
        &self,
        db: &Connection,
        target: Op,
        input: &Value,
    ) -> Result<Value> {
        let ns = id(input, "source")?;
        let b = Binding::load(db, ns)?;
        let mut result = json!({"source":ns,"epoch":b.epoch});
        if target == Op::Recover && review::interactive(input) {
            return self.recovery_preview(db, &b, input).await;
        }
        if target == Op::Trust
            && let Some(input) = input.get("sharing")
        {
            result["sharing"] = json!(credentials::Sharing::parse(input)?);
            result["origin"] = json!(b.settings.origin);
            result["warning"] = json!(crate::projection::Disclosure::WARNING);
            return Ok(result);
        }
        if matches!(target, Op::Review | Op::Link | Op::Merge | Op::Restore) {
            let items = local::approved_group(db, &b, input)?;
            if target == Op::Review && input["identity"] == true {
                result["identity"] = self.peer_preview(db, &b, &items)?.0;
            } else if items.iter().any(|i| i["change"]["kind"] == "DeviceGrant") {
                return Err(REVIEW);
            }
            if target == Op::Restore {
                let catalog = Catalog::load(db)?;
                let mut discarded = vec![];
                for item in &items {
                    let change = &item["change"];
                    let key = Key::from_resource(change)?;
                    let pair = crate::ownership::Pair {
                        namespace_id: ns.into(),
                        resource_id: id(change, "resourceId")?.into(),
                    };
                    let entry = catalog.entry(&key).ok_or(MISSING)?;
                    let link = catalog.association(&pair).ok_or(MISSING)?;
                    if link.key != key
                        || link.status != crate::ownership::Status::Active
                        || link.version.as_ref().is_none_or(|v| {
                            v.epoch != b.epoch
                                || item["revision"]
                                    .as_u64()
                                    .is_none_or(|n| n == 0 || n > v.revision)
                        })
                    {
                        return Err(STALE);
                    }
                    if entry.dirty {
                        discarded
                            .push(json!({"resource":key,"pending_delete":entry.pending_delete}));
                    }
                }
                result["discarded_edits"] = json!(discarded);
            }
            if input["accept_sensitive"] == true {
                if self.slots.is_none() {
                    return Err(REVIEW);
                }
                result["warning"] = json!(crate::projection::Disclosure::WARNING);
                result["destinations"]=Value::Array(items.iter().filter_map(|item|{
                    let spec=&item["change"]["content"]["resource"]["spec"];
                    let host=spec["host"].as_str().map(str::to_owned).or_else(||url::Url::parse(spec["source"]["url"].as_str()?).ok()?.host_str().map(str::to_owned))?;
                    Some(json!({"host":host,"port":spec["port"],"protocol":spec["protocol"]}))
                }).collect());
            }
            let mut selected = credentials::selections(input)?;
            if !selected.is_empty() {
                let mut destinations = Vec::new();
                for item in &items {
                    let change = &item["change"];
                    let rid = id(change, "resourceId")?;
                    if let Some(slot) = selected.remove(rid) {
                        credentials::check(change, &slot, &self.references)?;
                        let spec = &change["content"]["resource"]["spec"];
                        destinations.push(json!({"resource_id":rid,"host":spec["host"],"port":spec["port"],"protocol":spec["protocol"],"tls":spec["options"]["tls"],"digest":change["digest"]}));
                    }
                }
                if !selected.is_empty() {
                    return Err(INVALID);
                }
                result["binding_targets"] = json!(destinations);
            }
            result["group_digest"] = json!(hash(&json!(items))?);
            result["changes"] = json!(
                items
                    .iter()
                    .map(|i| local::metadata(&i["change"]))
                    .collect::<Vec<_>>()
            );
        }
        match target {
            Op::InitializeSigning => {
                b.allow(db, Transfer::Payload)?;
                return self.genesis(&b, input, uuid()?).await;
            }
            Op::Sign => {
                let outbox = b.outbox(db)?;
                let commit = outbox
                    .queue()
                    .commit(id(input, "commit_id")?)
                    .ok_or(MISSING)?;
                result["statement"] = commit_statement(commit).ok_or(INVALID)?;
                result["resources"] = json!(
                    commit["changes"]
                        .as_array()
                        .ok_or(INVALID)?
                        .iter()
                        .map(local::metadata)
                        .collect::<Vec<_>>()
                );
            }
            Op::Migrate => {
                let next = registration(input, false)?;
                if next.settings.namespace_id != ns {
                    return Err(INVALID);
                }
                result["destination"] = json!(next.settings.origin);
                result["uploads_paused"] = json!(true);
            }
            Op::Detach
            | Op::Localize
            | Op::Link
            | Op::Merge
            | Op::Restore
            | Op::Review
            | Op::Trust
            | Op::Recover => {
                let catalog = Catalog::load(db)?;
                let affected:Vec<_>=catalog.declarations().filter(|(k,_)|catalog.sources(k).any(|p|p.namespace_id==ns))
              .map(|(k,e)|json!({"resource":k,"dirty":e.dirty,"shared":catalog.sources(k).count()>1})).collect();
                result["affected"] = json!(affected);
                result["authorization_generation"] = json!((self.owners)().ok_or(STALE)?.1);
            }
            _ => (),
        }
        Ok(result)
    }
    pub(super) async fn initialize(
        &self,
        db: &Connection,
        b: &Binding,
        body: &Value,
        review: &Review,
        key: &str,
    ) -> Result<Value> {
        b.allow(db, Transfer::Payload)?;
        let publication = &body["publication"];
        if unsigned(publication)? != review.detail["publication"] {
            return Err(STALE);
        }
        let cid = id(&publication["commit"], "commitId")?.to_owned();
        let current = self.genesis(b, body, cid.clone()).await?;
        if current != review.detail {
            return Err(STALE);
        }
        use pathchord_sync_protocol::{
            evidence,
            trust::{LocalTrust, Operation},
        };
        let Some(Operation::Genesis(roots)) = evidence::operation(&publication["commit"]) else {
            return Err(INVALID);
        };
        let mut trust = LocalTrust::new(b.settings.namespace_id.clone(), b.epoch.clone());
        evidence::initialize(
            &mut trust,
            Some(publication),
            true,
            Some(roots),
            &Default::default(),
        )
        .map_err(|_| REVIEW)?;
        let receipt = self
            .remote
            .call(
                b,
                Call::Post(
                    "publications",
                    publication,
                    key,
                    Some(field(&current, "validator")?),
                ),
            )
            .await?
            .body;
        if receipt["digest"] != hash(publication)?
            || receipt["commitId"] != cid
            || receipt["epoch"] != b.epoch
            || receipt["namespaceId"] != b.settings.namespace_id
            || receipt["revision"] != publication["candidate"]["revision"]
        {
            return Err(STALE);
        }
        db.execute(
            "UPDATE sync_bindings SET mode='signed' WHERE ns=?",
            [&b.settings.namespace_id],
        )?;
        Ok(
            json!({"source":b.settings.namespace_id,"commit_id":cid,"revision":receipt["revision"],"mode":"signed","confirmation_required":true}),
        )
    }

    pub(super) fn migrate(
        &self,
        tx: &rusqlite::Transaction<'_>,
        b: &Binding,
        body: &Value,
        op: Op,
    ) -> Result<Value> {
        let ns = &b.settings.namespace_id;
        if op == Op::Migrate {
            let next = registration(body, false)?;
            if next.settings.namespace_id != *ns {
                return Err(INVALID);
            }
            recovery::begin_migration(tx, &b.settings, &next.settings, &b.epoch, &next.token)?;
            tx.execute("DELETE FROM sync_poll WHERE ns=?", [ns])?;
            tx.execute("DELETE FROM sync_sharing WHERE ns=?", [ns])?;
            tx.execute(
                "UPDATE sync_bindings SET settings=?,token=? WHERE ns=?",
                params![
                    serde_json::to_string(&next.settings)?,
                    next.token.as_str(),
                    ns
                ],
            )?;
        } else if body["action"] == "freeze" {
            recovery::freeze(tx, ns, &b.epoch)?;
        } else if body["action"] == "review_destination" {
            let consent = serde_json::from_value(body["consent"].clone())?;
            recovery::review(tx, &b.settings, &b.epoch, &b.token, &consent)?;
        } else {
            return Err(INVALID);
        }
        Ok(json!({"source":ns,"uploads_paused":true}))
    }

    // A queued push may be the first contact after an administrator froze
    // the Namespace. Persist that decision even if no pull was requested.
    async fn manifest(&self, b: &Binding) -> Result<Option<Value>> {
        let manifest = self
            .remote
            .call(b, Call::Get(Read::Manifest, None))
            .await?
            .body;
        let ns = &b.settings.namespace_id;
        if manifest["namespaceId"] != *ns || manifest["epoch"] != b.epoch {
            return Err(STALE);
        }
        if manifest["frozen"] == true {
            return Ok(None);
        }
        if !matches!(manifest["mode"].as_str(), Some("unsigned" | "signed"))
            || manifest["frozen"] != false
            || b.mode == "signed" && manifest["mode"] != "signed"
        {
            return Err(STALE);
        }
        Ok(Some(manifest))
    }

    // No local database or controller lock is held by a scheduled download.
    // A frozen manifest is a durable pause even when returned by the final check.
    pub(super) async fn download(&self, b: &Binding) -> Result<Option<Download>> {
        let access = self.remote.call(b, Call::Get(Read::Access, None)).await?;
        let grant = source::Access::from_api(&access.body)?;
        let ns = &b.settings.namespace_id;
        let directory = self.pages(b, Read::Revocations).await?;
        let Some(manifest) = self.manifest(b).await? else {
            return Ok(None);
        };
        let pages = if b.settings.direction == Direction::Push {
            vec![]
        } else {
            self.pages(b, Read::Changes).await?
        };
        let Some(check) = self.manifest(b).await? else {
            return Ok(None);
        };
        if check != manifest {
            return Err(STALE);
        }
        let mut records = vec![];
        let receiving = b.projection(self.role, "receive")?;
        let mut withheld = std::collections::BTreeSet::new();
        for item in pages
            .iter()
            .flat_map(|page| page["items"].as_array().into_iter().flatten())
        {
            let c = &item["change"];
            if !grant.scope.as_ref().is_some_and(|s| s.matches(c)) || !b.settings.include.matches(c)
            {
                return Err(DENIED);
            }
            if !digest_string(&c["digest"]) || hash(&c["content"])? != c["digest"] {
                return Err(INVALID);
            }
            let group = (
                id(item, "commitId")?.to_owned(),
                id(c, "groupId")?.to_owned(),
            );
            if b.settings.exclude.iter().any(|s| s.matches(c))
                || (c["kind"] == "Subscription"
                    && !b
                        .approved("receive")
                        .any(|v| v == crate::projection::Sensitive::Subscription))
                || (c["operation"] != "delete"
                    && (c["content"].get("credentials").is_some() || c["kind"] == "Subscription")
                    && receiving
                        .receive(&c["content"], None, &self.references)
                        .is_err())
            {
                withheld.insert(group);
                continue;
            }
            records.push(item.clone());
        }
        // A local exclusion must never turn the rest of its atomic group
        // into an apparently complete proposal, even across page boundaries.
        for item in &mut records {
            let group = (
                id(item, "commitId")?.to_owned(),
                id(&item["change"], "groupId")?.to_owned(),
            );
            if withheld.contains(&group) {
                item["truncated"] = json!(true)
            }
        }
        if b.settings.direction != Direction::Push {
            crate::selection::stage(ns, &b.epoch, &pages, |_| (false, Default::default()))
                .map_err(|_| STALE)?;
        }
        Ok(Some(Download {
            mode: field(&manifest, "mode")?.into(),
            directory: serde_json::to_string(&directory)?,
            records,
        }))
    }
    pub(super) fn stage(tx: &Connection, b: &Binding, download: &Download) -> Result<()> {
        let ns = &b.settings.namespace_id;
        if b.settings.direction != Direction::Push {
            tx.execute("DELETE FROM sync_inbox WHERE ns=?", [ns])?;
        }
        for item in &download.records {
            let c = &item["change"];
            tx.execute(
                "INSERT INTO sync_inbox VALUES(?,?,?,?,?)",
                params![
                    ns,
                    b.epoch,
                    item["revision"].as_i64().ok_or(INVALID)?,
                    id(c, "resourceId")?,
                    serde_json::to_string(item)?
                ],
            )?;
        }
        tx.execute(
            "UPDATE sync_bindings SET mode=? WHERE ns=?",
            params![download.mode, ns],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO sync_directory(ns,pages) VALUES(?,?)",
            params![ns, download.directory],
        )?;
        Ok(())
    }
    pub(super) async fn fetch(
        &self,
        db: &mut Connection,
        b: &Binding,
        source: &ConfigurationSource,
        pull: bool,
    ) -> Result<Value> {
        b.allow(db, Transfer::Refresh)?;
        if b.settings.direction == Direction::Push {
            return Err(DENIED);
        }
        let Some(download) = self.download(b).await? else {
            recovery::freeze(db, &b.settings.namespace_id, &b.epoch)?;
            return Err(REVIEW);
        };
        let tx = db.transaction()?;
        Self::stage(&tx, b, &download)?;
        tx.execute("INSERT INTO sync_poll(ns,serial) VALUES(?,1) ON CONFLICT(ns) DO UPDATE SET serial=serial+1",[&b.settings.namespace_id])?;
        tx.commit()?;
        let records = download.records;
        let count = records.len();
        let applied = if pull {
            self.apply_reviewed(db, b, source, &records).await?
        } else {
            0
        };
        Ok(
            json!({"source":b.settings.namespace_id,"staged":count,"applied":applied,"pending":count-applied}),
        )
    }
}

impl Controller {
    pub(super) async fn push(
        &self,
        db: &mut Connection,
        b: &Binding,
        body: &Value,
        source: &ConfigurationSource,
    ) -> Result<Value> {
        use crate::outbox::{Operation, Submission};
        let ns = &b.settings.namespace_id;
        let cid = id(body, "commit_id")?;
        let mut queue = b.outbox(db)?;
        if let Some(lookup) = queue.lookup(cid).cloned() {
            b.allow(db, Transfer::Receipt)?;
            let reply = self.remote.call(b, Call::Receipt(&lookup)).await?;
            queue.acknowledge(db, &lookup, &reply.body)?;
            return Ok(json!({"source":ns,"commit_id":cid,"reconciled":true}));
        }
        b.allow(db, Transfer::Payload)?;
        if b.settings.direction == Direction::Pull {
            return Err(DENIED);
        }
        if self.manifest(b).await?.is_none() {
            recovery::freeze(db, ns, &b.epoch)?;
            return Err(REVIEW);
        }
        let access = self.remote.call(b, Call::Get(Read::Access, None)).await?;
        let access = source::Access::from_api(&access.body)?;
        if !access.writable {
            return Err(DENIED);
        }
        let candidate = self
            .remote
            .call(b, Call::Get(Read::Candidate, None))
            .await?;
        let tip = &candidate.body;
        let mut head: Version = serde_json::from_value(tip["candidate"].clone())?;
        if head.namespace_id != *ns || head.epoch != b.epoch {
            return Err(STALE);
        }
        head.revision = head.revision.checked_sub(1).ok_or(STALE)?;
        let commit = queue.queue().commit(cid).ok_or(MISSING)?.clone();
        let mut resources = HashMap::new();
        let catalog = Catalog::load(db)?;
        for change in commit["changes"].as_array().ok_or(INVALID)? {
            if !access.scope.as_ref().is_some_and(|s| s.matches(change))
                || !b.settings.include.matches(change)
                || b.settings.exclude.iter().any(|s| s.matches(change))
            {
                return Err(DENIED);
            }
            let resource = id(change, "resourceId")?;
            let pair = crate::ownership::Pair {
                namespace_id: ns.clone(),
                resource_id: resource.into(),
            };
            let link = catalog.association(&pair).ok_or(REVIEW)?;
            if let Some(base) = &link.version {
                let stored:Option<String>=db.query_row("SELECT record FROM sync_inbox WHERE ns=? AND epoch=? AND resource=? ORDER BY revision DESC LIMIT 1",params![ns,b.epoch,resource],|r|r.get(0)).optional()?;
                let record: Value = serde_json::from_str(&stored.ok_or(REVIEW)?)?;
                if record["revision"] != base.revision
                    || base.epoch != b.epoch
                    || !access
                        .scope
                        .as_ref()
                        .is_some_and(|s| s.matches(&record["change"]))
                {
                    return Err(STALE);
                }
                resources.insert(
                    resource.into(),
                    ResourceHead {
                        revision: base.revision,
                        commit_id: id(&record, "commitId")?.into(),
                        deleted: record["change"]["operation"] == "delete",
                    },
                );
            }
        }
        if b.mode == "signed" && tip["mode"] != "signed" {
            return Err(STALE);
        }
        let submission = if body["publish"] == true {
            let cp = body["checkpoint"].clone();
            if (tip["mode"] == "signed") == cp.is_null() {
                return Err(REVIEW);
            }
            Submission::Publish {
                body: json!({"operation":"publish","candidate":tip["candidate"],"commit":&commit,"checkpoint":cp}),
                if_match: candidate.etag.ok_or(STALE)?,
            }
        } else {
            Submission::Proposal
        };
        let snapshot = Snapshot {
            head,
            checkpoint: tip["checkpointDigest"].as_str().map(str::to_owned),
            resources,
        };
        self.recheck_delivery(db, source, b, &commit).await?;
        let dispatch = queue.prepare(db, cid, |_, _| Ok((snapshot, submission)))?;
        let request = &dispatch.lookup;
        let endpoint = match request.operation {
            Operation::Proposal => "commits",
            Operation::Publish => "publications",
        };
        let response = self
            .remote
            .call(
                b,
                Call::Post(
                    endpoint,
                    &dispatch.body,
                    &request.request_id,
                    dispatch.if_match.as_deref(),
                ),
            )
            .await;
        let status = match response {
            Ok(doc) => {
                queue.acknowledge(db, request, &doc.body)?;
                if endpoint == "commits" {
                    "pending_review"
                } else {
                    "published"
                }
            }
            Err(Failure(Code::GenerationConflict | Code::CapabilityDenied, _, _)) => {
                queue.refused(db, request)?;
                "refused"
            }
            Err(_) => "unconfirmed",
        };
        Ok(
            json!({"partial":matches!(status,"refused"|"unconfirmed"),"targets":[{"source":ns,"commit_id":cid,"status":status}]}),
        )
    }
}
