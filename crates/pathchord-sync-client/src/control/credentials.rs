//! Bind an existing private TransitProxy slot only from a local review. Neither
//! the server nor the Web gateway may choose a credential on the host.
use super::*;
use crate::{
    ownership::Definition,
    projection::{self, Credential, PrivateStore},
};
use std::collections::BTreeMap;

type Resolve = dyn Fn(&str) -> Option<Credential> + Send + Sync;
#[derive(Clone, Default)]
pub(super) struct References(pub Option<Arc<Resolve>>);

impl PrivateStore for References {
    fn resolve(&self, reference: &str) -> Option<Credential> {
        (self.0.as_ref()?)(reference)
    }
    fn stage(&mut self, _: Credential) -> Option<String> {
        None
    }
}

impl Controller {
    pub fn with_private_references(
        mut self,
        exists: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.references = References(Some(Arc::new(move |slot| {
            exists(slot).then(Credential::new)
        })));
        self
    }
    pub fn with_private_provider(
        mut self,
        resolve: impl Fn(&str) -> Option<Credential> + Send + Sync + 'static,
    ) -> Self {
        self.references = References(Some(Arc::new(resolve)));
        self
    }
}

pub(super) fn selections(body: &Value) -> Result<BTreeMap<String, String>> {
    let Some(input) = body.get("credentials") else {
        return Ok(BTreeMap::new());
    };
    let selected: BTreeMap<String, String> = serde_json::from_value(input.clone())?;
    if selected.is_empty()
        || selected
            .iter()
            .any(|(id, slot)| !valid_id(id) || !projection::valid_slot(slot))
    {
        return Err(INVALID);
    }
    Ok(selected)
}

pub(super) fn check(change: &Value, slot: &str, store: &References) -> Result<()> {
    let content = &change["content"];
    if change["kind"] != "TransitProxy"
        || content["resource"]["kind"] != "TransitProxy"
        || content["requires"] != json!(["spec.credentialsRef"])
        || content.get("credentials").is_some()
        || !projection::plain_update(Role::Ingress, &json!({"resource":content["resource"]}))
        || store.resolve(slot).is_none()
    {
        return Err(REVIEW);
    }
    Ok(())
}

pub(super) fn binding(slot: &str) -> [u8; 32] {
    Sha256::digest(slot.as_bytes()).into()
}

pub(super) fn materialize(
    b: &Binding,
    change: &Value,
    slot: &str,
    store: &References,
) -> Result<(Definition, Value)> {
    check(change, slot, store)?;
    let content = &change["content"];
    let src = Source::new(b.settings.clone())?;
    let policy = projection::Policy::new(Role::Ingress, &src);
    let mut approved = content["resource"].clone();
    approved["spec"]["credentialsRef"] = json!(slot);
    let staged = policy
        .receive(content, Some(&approved), store)
        .map_err(|_| REVIEW)?;
    // The exact target and slot were already bound to this local preview.
    // Any further change in scope must stop rather than bypass reconfirmation.
    let document = staged
        .materialize(&mut store.clone(), || false)
        .map_err(|_| REVIEW)?;
    Ok((
        Definition::projected(content, Some(binding(slot)))?,
        document,
    ))
}

#[derive(serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Sharing {
    pub class: projection::Sensitive,
    pub direction: String,
    pub enabled: bool,
}

impl Sharing {
    pub fn parse(input: &Value) -> Result<Self> {
        let s: Self = serde_json::from_value(input.clone())?;
        if !matches!(s.direction.as_str(), "send" | "receive") {
            return Err(INVALID);
        }
        Ok(s)
    }
    pub fn apply(&self, db: &Connection, b: &Binding) -> Result<Value> {
        let ns = &b.settings.namespace_id;
        let class = serde_json::to_string(&self.class)?;
        db.execute("INSERT INTO sync_sharing(ns,origin,direction,class,enabled) VALUES(?,?,?,?,?) ON CONFLICT(ns,origin,direction,class) DO UPDATE SET enabled=excluded.enabled",params![ns,b.settings.origin,self.direction,class,self.enabled])?;
        if self.direction == "receive" && !self.enabled {
            db.execute("DELETE FROM sync_inbox WHERE ns=?", [ns])?;
        }
        db.execute("INSERT INTO sync_poll(ns,serial) VALUES(?,1) ON CONFLICT(ns) DO UPDATE SET serial=serial+1",[ns])?;
        Ok(json!({"source":ns,"sharing":self}))
    }
}
pub(super) fn permissions(db: &Connection, settings: &Settings) -> Result<Vec<Sharing>> {
    let mut stmt=db.prepare("SELECT class,direction,enabled FROM sync_sharing WHERE ns=? AND origin=? ORDER BY direction,class")?;
    let mut result = Vec::new();
    for row in stmt.query_map(params![settings.namespace_id, settings.origin], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, bool>(2)?,
        ))
    })? {
        let (class, direction, enabled) = row?;
        result.push(Sharing {
            class: serde_json::from_str(&class)?,
            direction,
            enabled,
        });
    }
    Ok(result)
}

impl Binding {
    pub(super) fn approved(&self, direction: &str) -> impl Iterator<Item = projection::Sensitive> {
        self.sharing
            .iter()
            .filter(move |s| s.enabled && s.direction == direction)
            .map(|s| s.class)
    }
    pub(super) fn projection(&self, role: Role, direction: &str) -> Result<projection::Policy> {
        let src = Source::new(self.settings.clone())?;
        let mut p = projection::Policy::new(role, &src);
        for class in self.approved(direction) {
            p.enable(class, |_| true);
        }
        Ok(p)
    }
}

impl Controller {
    pub fn with_slot_directory(mut self, path: PathBuf) -> Self {
        self.slots = Some(path);
        self
    }

    // A committed workspace receipt wins over a later interrupted YAML write.
    // Only uncommitted, locally allocated random names may be reclaimed.
    pub(super) fn recover_slots(&self, db: &Connection) -> Result<()> {
        let Some(root) = &self.slots else {
            return Ok(());
        };
        let mut q = db.prepare("SELECT slot FROM sync_slot_journal")?;
        for row in q.query_map([], |r| r.get::<_, String>(0))? {
            let slot = row?;
            if !slot.strip_prefix("sync-").is_some_and(valid_id) {
                return Err(STORE);
            }
            if !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
                return Err(STORE);
            }
            match std::fs::remove_file(root.join(&slot)) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(STORE),
            }
            db.execute("DELETE FROM sync_slot_journal WHERE slot=?", [slot])?;
        }
        Ok(())
    }
}

pub(super) struct Slots<'a> {
    pub controller: &'a Controller,
    pub db: &'a Connection,
}
impl PrivateStore for Slots<'_> {
    fn resolve(&self, reference: &str) -> Option<Credential> {
        self.controller.references.resolve(reference)
    }
    fn stage(&mut self, fields: Credential) -> Option<String> {
        use std::io::Write;
        let root = self.controller.slots.as_ref()?;
        let mut dir = std::fs::DirBuilder::new();
        dir.recursive(true);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            dir.mode(0o700);
            options.mode(0o600);
        }
        dir.create(root).ok()?;
        if !std::fs::symlink_metadata(root).is_ok_and(|m| m.is_dir()) {
            return None;
        }
        let slot = format!("sync-{}", uuid().ok()?);
        let path = root.join(&slot);
        let mut file = options.open(&path).ok()?;
        if self
            .db
            .execute("INSERT INTO sync_slot_journal VALUES(?)", [&slot])
            .is_err()
        {
            drop(file);
            let _ = std::fs::remove_file(path);
            return None;
        }
        let data = Zeroizing::new(serde_json::to_vec(&fields).ok()?);
        file.write_all(&data).ok()?;
        file.sync_all().ok()?;
        drop(file);
        if self.resolve(&slot)? != fields {
            return None;
        }
        Some(slot)
    }
}

impl Controller {
    /// Never re-use an old disclosure after a local edit, credential rotation
    /// or origin change. Uncertain attempts use the separate receipt-only path.
    pub(super) async fn recheck_delivery(
        &self,
        db: &mut Connection,
        source: &ConfigurationSource,
        b: &Binding,
        commit: &Value,
    ) -> Result<()> {
        let fresh = Binding::load(db, &b.settings.namespace_id)?;
        if fresh.settings.origin != b.settings.origin
            || fresh.epoch != b.epoch
            || fresh.token != b.token
        {
            return Err(STALE);
        }
        fresh.allow(db, Transfer::Payload)?;
        let policy = fresh.projection(self.role, "send")?;
        let changes = commit["changes"].as_array().ok_or(INVALID)?;
        let selected = changes
            .iter()
            .filter(|c| {
                c["operation"] != "delete"
                    && (!projection::plain_update(self.role, &c["content"])
                        || c["kind"] == "Subscription")
            })
            .collect::<Vec<_>>();
        if selected.is_empty() {
            return Ok(());
        }
        let snapshot = crate::workspace::Workspace::open(db, source, self.role, None)?
            .load()
            .await?;
        let mut docs = BTreeMap::new();
        for yaml in &snapshot.documents {
            for resource in pathchord_policy::resource_objects(yaml).map_err(|_| INVALID)? {
                let doc = serde_json::to_value(resource)?;
                let key = Key::from_resource(&doc)?;
                if docs.insert(key, doc).is_some() {
                    return Err(STALE);
                }
            }
        }
        for change in selected {
            let doc = docs.get(&Key::from_resource(change)?).ok_or(REVIEW)?;
            let projected = policy
                .project(projection::Origin::Declaration, doc, &self.references)
                .map_err(|_| REVIEW)?;
            if projected.content(&policy).map_err(|_| REVIEW)? != &change["content"] {
                return Err(REVIEW);
            }
        }
        Ok(())
    }
}
