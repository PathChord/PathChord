//! Role-local synchronization coordinator. Control receipts contain only
//! redacted results. Remote calls use typed paths and never hold a database
//! transaction or source lock while waiting for another host.
use crate::{
    outbox::{Outbox, Snapshot},
    ownership::{Catalog, Key},
    recovery::{self, Transfer},
    source::{self, Direction, Settings, Source},
};
use pathchord_config::{ConfigurationSource, Role, SourceTransaction};
use pathchord_core::management::{
    ErrorBody, ErrorCode as Code, GenerationExpectation, ManagementSource, RequestEnvelope,
    ResponseEnvelope, SyncDispatcher, SyncOperation as Op, SyncRole,
};
use pathchord_sync_protocol::{jcs::canonicalize, offline::Version};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fmt::Write, fs::OpenOptions, path::PathBuf, sync::Arc};
use zeroize::Zeroizing;

mod credentials;
mod identity;
mod local;
mod polling;
mod remote;
mod review;
use remote::{Binding, Endpoint, Remote};

type Result<T> = std::result::Result<T, Failure>;
#[derive(Debug)]
struct Failure(Code, &'static str, Option<source::Error>);
const INVALID: Failure = Failure(
    Code::ValidationFailed,
    "invalid synchronization request",
    None,
);
const STALE: Failure = Failure(
    Code::GenerationConflict,
    "preview or generation changed",
    None,
);
const STORE: Failure = Failure(
    Code::PersistenceUnavailable,
    "local synchronization state unavailable",
    None,
);
const DENIED: Failure = Failure(
    Code::CapabilityDenied,
    "operation outside current authority",
    None,
);
const MISSING: Failure = Failure(Code::NotFound, "synchronization record unavailable", None);
const REVIEW: Failure = Failure(
    Code::ValidationFailed,
    "independent local review required",
    None,
);
impl From<rusqlite::Error> for Failure {
    fn from(_: rusqlite::Error) -> Self {
        STORE
    }
}
impl From<serde_json::Error> for Failure {
    fn from(_: serde_json::Error) -> Self {
        INVALID
    }
}
impl From<source::Error> for Failure {
    fn from(e: source::Error) -> Self {
        match e {
            source::Error::Conflict => STALE,
            source::Error::Direction | source::Error::Access => DENIED,
            source::Error::Endpoint | source::Error::Response | source::Error::Rejected => INVALID,
            _ => Failure(
                Code::PersistenceUnavailable,
                "synchronization service unavailable",
                Some(e),
            ),
        }
    }
}
impl From<crate::ownership::Error> for Failure {
    fn from(_: crate::ownership::Error) -> Self {
        STALE
    }
}
impl From<crate::outbox::Error> for Failure {
    fn from(_: crate::outbox::Error) -> Self {
        STALE
    }
}
impl From<recovery::Error> for Failure {
    fn from(_: recovery::Error) -> Self {
        REVIEW
    }
}
impl From<crate::workspace::Error> for Failure {
    fn from(e: crate::workspace::Error) -> Self {
        match e {
            crate::workspace::Error::Store(_) => STORE,
            crate::workspace::Error::Edited
            | crate::workspace::Error::Conflict(_)
            | crate::workspace::Error::Recovery => STALE,
            _ => INVALID,
        }
    }
}
impl From<pathchord_config::ConfigurationError> for Failure {
    fn from(_: pathchord_config::ConfigurationError) -> Self {
        STALE
    }
}

fn hash(v: &Value) -> Result<String> {
    let bytes = canonicalize(v).map_err(|_| INVALID)?;
    Ok(Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        }))
}
fn uuid() -> Result<String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| STORE)?;
    bytes[6] = bytes[6] & 15 | 64;
    bytes[8] = bytes[8] & 63 | 128;
    let s = format!("{:032x}", u128::from_be_bytes(bytes));
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &s[..8],
        &s[8..12],
        &s[12..16],
        &s[16..20],
        &s[20..]
    ))
}
fn valid_id(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit() && !b.is_ascii_uppercase(),
        })
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().filter(|s| !s.is_empty()).ok_or(INVALID)
}
fn id<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    field(v, k).and_then(|s| if valid_id(s) { Ok(s) } else { Err(INVALID) })
}
fn scope(value: u64) -> GenerationExpectation {
    GenerationExpectation {
        scope: "sync".into(),
        value,
    }
}
fn generation(db: &Connection) -> Result<u64> {
    let n: i64 = db.query_row(
        "SELECT generation FROM local_sync WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    n.try_into().map_err(|_| STORE)
}

#[derive(Clone)]
pub struct Controller {
    role: Role,
    data: PathBuf,
    config: PathBuf,
    embedded: Option<Arc<Zeroizing<Vec<u8>>>>,
    owners: Arc<dyn Fn() -> Option<(u64, u64)> + Send + Sync>,
    grants_clear: Arc<dyn Fn(&str) -> bool + Send + Sync>,
    remote: Arc<dyn Remote>,
    references: credentials::References,
    slots: Option<PathBuf>,
    peer: Option<Arc<identity::Owner>>,
    activation: tokio::sync::watch::Sender<()>,
    bindings: tokio::sync::watch::Sender<()>,
    gate: Arc<tokio::sync::Mutex<()>>,
}
impl Controller {
    pub fn new(
        role: Role,
        data: PathBuf,
        config: PathBuf,
        owners: impl Fn() -> Option<(u64, u64)> + Send + Sync + 'static,
    ) -> Self {
        Self {
            role,
            data,
            config,
            embedded: None,
            owners: Arc::new(owners),
            grants_clear: Arc::new(|_| false),
            remote: Arc::new(Endpoint),
            references: Default::default(),
            slots: None,
            peer: None,
            activation: tokio::sync::watch::channel(()).0,
            bindings: tokio::sync::watch::channel(()).0,
            gate: Default::default(),
        }
    }
    pub fn with_embedded_profile(self, profile: Zeroizing<Vec<u8>>) -> Self {
        self.with_shared_profile(Arc::new(profile))
    }

    pub fn with_shared_profile(mut self, profile: Arc<Zeroizing<Vec<u8>>>) -> Self {
        self.embedded = Some(profile);
        self
    }

    /// Without a grant owner, detaching must fail closed. Never report a
    /// completed detach while the source still grants a traffic identity.
    pub fn with_grant_check(
        mut self,
        clear: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.grants_clear = Arc::new(clear);
        self
    }
    pub fn activation_changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.activation.subscribe()
    }

    fn role(&self) -> SyncRole {
        match self.role {
            Role::Ingress => SyncRole::Ingress,
            Role::Egress => SyncRole::Egress,
        }
    }
    fn open(&self) -> Result<Connection> {
        use std::fs;
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&self.data).map_err(|_| STORE)?;
        if !fs::symlink_metadata(&self.data).is_ok_and(|m| m.is_dir()) {
            return Err(STORE);
        }
        let path = self.data.join("workspace.sqlite");
        let mut file = OpenOptions::new();
        file.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            file.mode(0o600);
        }
        match file.open(&path) {
            Ok(_) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(_) => return Err(STORE),
        }
        let meta = fs::symlink_metadata(&path).map_err(|_| STORE)?;
        if !meta.is_file() {
            return Err(STORE);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o077 != 0 {
                return Err(STORE);
            }
        }
        let db = Connection::open_with_flags(
            path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        db.execute_batch("PRAGMA secure_delete=ON;
        CREATE TABLE IF NOT EXISTS local_sync(singleton INTEGER PRIMARY KEY CHECK(singleton=1), generation INTEGER NOT NULL);
        INSERT OR IGNORE INTO local_sync VALUES(1,0);
        CREATE TABLE IF NOT EXISTS sync_bindings(ns TEXT PRIMARY KEY,settings TEXT NOT NULL,epoch TEXT NOT NULL,token TEXT NOT NULL,baseline TEXT,mode TEXT NOT NULL,owner TEXT);
        CREATE TABLE IF NOT EXISTS sync_recovery_reviews(ns TEXT PRIMARY KEY,actor TEXT NOT NULL,plan TEXT NOT NULL,detail TEXT NOT NULL,phase TEXT NOT NULL);
        CREATE TRIGGER IF NOT EXISTS clear_sync_review AFTER DELETE ON sync_bindings BEGIN DELETE FROM sync_recovery_reviews WHERE ns=OLD.ns; END;
        CREATE TABLE IF NOT EXISTS sync_slot_journal(slot TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS sync_sharing(ns TEXT,origin TEXT,direction TEXT,class TEXT,enabled INTEGER NOT NULL,PRIMARY KEY(ns,origin,direction,class));
        CREATE TRIGGER IF NOT EXISTS clear_sharing AFTER DELETE ON sync_bindings BEGIN DELETE FROM sync_sharing WHERE ns=OLD.ns; END;
        CREATE TABLE IF NOT EXISTS sync_poll(ns TEXT PRIMARY KEY, serial INTEGER NOT NULL DEFAULT 0, status TEXT, last_success INTEGER, next_attempt INTEGER);
        CREATE TRIGGER IF NOT EXISTS sync_poll_cleanup AFTER DELETE ON sync_bindings BEGIN DELETE FROM sync_poll WHERE ns=OLD.ns; END;
        CREATE TABLE IF NOT EXISTS sync_directory(ns TEXT PRIMARY KEY,pages TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sync_inbox(ns TEXT NOT NULL,epoch TEXT NOT NULL,revision INTEGER NOT NULL,resource TEXT NOT NULL,record TEXT NOT NULL,PRIMARY KEY(ns,epoch,revision,resource));
        CREATE TABLE IF NOT EXISTS sync_previews(id TEXT PRIMARY KEY,actor TEXT NOT NULL,operation TEXT NOT NULL,body TEXT NOT NULL,stamp TEXT NOT NULL,detail TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS sync_receipts(actor TEXT NOT NULL,request TEXT NOT NULL,digest TEXT NOT NULL,generation INTEGER NOT NULL,result TEXT NOT NULL,PRIMARY KEY(actor,request));
        CREATE TABLE IF NOT EXISTS sync_audit(sequence INTEGER PRIMARY KEY,actor TEXT NOT NULL,operation TEXT NOT NULL,outcome TEXT NOT NULL);
        ")?;
        crate::publication::initialize(&db).map_err(|_| STORE)?;
        Ok(db)
    }
}

#[derive(Clone)]
struct Review {
    id: String,
    stamp: String,
    detail: Value,
}
struct Receipt<'a> {
    actor: &'a str,
    request_id: &'a str,
    digest: &'a str,
    current: u64,
    review: Option<&'a Review>,
}
impl Receipt<'_> {
    fn commit(&self, tx: rusqlite::Transaction<'_>, saved: &Value) -> Result<()> {
        if !self.record(&tx, saved)? {
            return Err(STALE);
        }
        tx.commit()?;
        Ok(())
    }

    fn record(&self, tx: &rusqlite::Transaction<'_>, saved: &Value) -> rusqlite::Result<bool> {
        if tx.execute(
            "UPDATE local_sync SET generation=generation+1 WHERE singleton=1 AND generation=?",
            [self.current as i64],
        )? != 1
        {
            return Ok(false);
        }
        if let Some(review) = self.review {
            tx.execute("DELETE FROM sync_previews WHERE id=?", [&review.id])?;
        }
        tx.execute(
            "INSERT INTO sync_receipts VALUES(?,?,?,?,?)",
            params![
                self.actor,
                self.request_id,
                self.digest,
                self.current as i64 + 1,
                saved.to_string()
            ],
        )?;
        Ok(true)
    }
}

fn identity(actor: &str, channel: ManagementSource) -> String {
    format!("{}/{}", channel.as_str(), actor)
}
fn plan(op: Op, body: &Value) -> Result<String> {
    let mut input = body.clone();
    let fields = input.as_object_mut().ok_or(INVALID)?;
    fields.remove("preview_id");
    match op {
        Op::Sign => {
            fields.remove("signatures");
            fields.remove("keys");
        }
        Op::InitializeSigning => {
            fields.remove("publication");
        }
        _ => (),
    }
    hash(&input)
}
fn requires_preview(op: Op) -> bool {
    matches!(
        op,
        Op::Sign
            | Op::InitializeSigning
            | Op::Link
            | Op::Localize
            | Op::Detach
            | Op::Migrate
            | Op::Recover
            | Op::Review
            | Op::Trust
            | Op::Merge
            | Op::Restore
    )
}
fn persisted_stamp(
    files: &std::collections::BTreeMap<PathBuf, String>,
    owners: (u64, u64),
    generation: u64,
    workspace: i64,
) -> Result<String> {
    let mut hashes = vec![];
    for (path, body) in files {
        hashes.push((path.to_str().ok_or(STALE)?, hash(&json!(body))?));
    }
    hash(&json!([generation, workspace, owners, hashes]))
}
impl Controller {
    async fn stamp(
        &self,
        db: &Connection,
        source: &ConfigurationSource,
        generation: u64,
    ) -> Result<String> {
        let docs = source.load().await?;
        let mut files = std::collections::BTreeMap::new();
        for (path, text) in docs.files.into_iter().zip(docs.documents) {
            files.insert(
                path.strip_prefix(source.base_directory())
                    .map_err(|_| STALE)?
                    .to_owned(),
                text,
            );
        }
        // Database-only edits can change a preview without touching user YAML.
        let workspace = if db.table_exists(None, "workspace")? {
            db.query_row("SELECT generation FROM workspace WHERE id=1", [], |row| {
                row.get(0)
            })?
        } else {
            0
        };
        persisted_stamp(&files, (self.owners)().ok_or(STALE)?, generation, workspace)
    }
    fn validate_review(
        db: &Connection,
        actor: &str,
        op: Op,
        body: &Value,
        stamp: &str,
    ) -> Result<Review> {
        let handle = id(body, "preview_id")?;
        let (observed,detail):(String,String)=db.query_row(
            "SELECT stamp,detail FROM sync_previews WHERE id=? AND actor=? AND operation=? AND body=?",
            params![handle,actor,op.as_str(),plan(op,body)?],|r|Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or(STALE)?;
        if observed != stamp {
            return Err(STALE);
        }
        Ok(Review {
            id: handle.into(),
            stamp: observed,
            detail: serde_json::from_str(&detail)?,
        })
    }

    async fn execute(
        &self,
        request: &RequestEnvelope,
        channel: ManagementSource,
        db: &mut Connection,
        source: &ConfigurationSource,
    ) -> Result<(u64, Value)> {
        let op = Op::parse(&request.operation).ok_or(INVALID)?;
        let actor = identity(&request.actor.id, channel);
        let digest = hash(&json!([op, request.body]))?;
        let request_id = &request.request_id;
        if op.is_mutation() {
            let saved:Option<(String,i64,String)>=db.query_row("SELECT digest,generation,result FROM sync_receipts WHERE actor=? AND request=?",
                params![actor,request_id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?))).optional()?;
            if let Some((prior, n, result)) = saved {
                if prior != digest {
                    return Err(Failure(
                        Code::IdempotencyConflict,
                        "request ID reused with different inputs",
                        None,
                    ));
                }
                let mut saved = serde_json::from_str(&result)?;
                if op == Op::Detach {
                    saved = self.finish_detach(db, &actor, request_id, saved)?;
                }
                return Ok((n.try_into().map_err(|_| STORE)?, saved));
            }
        }
        let current = generation(db)?;
        if request
            .expected_generation
            .as_ref()
            .is_some_and(|g| g.value != current)
        {
            return Err(STALE);
        }
        let body = &request.body;
        if matches!(op, Op::Status | Op::History | Op::Diff) {
            return Ok((current, local::read(db, op, body)?));
        }
        if op == Op::Preview {
            let target = Op::parse(field(body, "operation")?).ok_or(INVALID)?;
            let input = &body["body"];
            let stamp = self.stamp(db, source, current).await?;
            let mut detail = self.preview(db, target, input).await?;
            if stamp != self.stamp(db, source, current).await? || generation(db)? != current {
                return Err(STALE);
            }
            let handle = uuid()?;
            db.execute(
                "INSERT INTO sync_previews VALUES(?,?,?,?,?,?)",
                params![
                    handle,
                    actor,
                    target.as_str(),
                    plan(target, input)?,
                    stamp,
                    serde_json::to_string(&detail)?
                ],
            )?;
            detail["preview_id"] = json!(handle);
            detail["operation"] = json!(target);
            return Ok((current, detail));
        }
        let review = if requires_preview(op) {
            Some(Self::validate_review(
                db,
                &actor,
                op,
                body,
                &self.stamp(db, source, current).await?,
            )?)
        } else {
            None
        };
        let mut key = hash(&json!([actor, request_id, op]))?;
        key.truncate(32);
        for pos in [20, 16, 12, 8] {
            key.insert(pos, '-');
        }
        key.replace_range(14..15, "4");
        key.replace_range(19..20, "8");
        let receipt = Receipt {
            actor: &actor,
            request_id,
            digest: &digest,
            current,
            review: review.as_ref(),
        };
        let result = match op {
            Op::Join | Op::Configure => self.configure(db, op, body, &key).await?,
            _ => {
                let ns = id(body, "source")?;
                let binding = Binding::load(db, ns)?;
                match op {
                    Op::Review if body["identity"] == true => {
                        let result = self.approve_peer(db, &binding, body, &receipt).await?;
                        return Ok((current + 1, result));
                    }
                    Op::Localize | Op::Link | Op::Review | Op::Merge | Op::Restore | Op::Detach => {
                        let result = self
                            .workspace_action(db, source, op, &binding, body, &receipt)
                            .await?;
                        return Ok((current + 1, result));
                    }
                    Op::Trust => {
                        let tx = db.transaction()?;
                        let result = if let Some(input) = body.get("sharing") {
                            credentials::Sharing::parse(input)?.apply(&tx, &binding)?
                        } else {
                            local::trust(&tx, ns, body)?
                        };
                        receipt.commit(tx, &result)?;
                        return Ok((current + 1, result));
                    }
                    Op::Invite => self.invite(db, &binding, body, &key).await?,
                    Op::Fetch | Op::Pull => {
                        self.fetch(db, &binding, source, op == Op::Pull).await?
                    }
                    Op::Push => self.push(db, &binding, body, source).await?,
                    Op::InitializeSigning => {
                        self.initialize(db, &binding, body, review.as_ref().ok_or(STALE)?, &key)
                            .await?
                    }
                    Op::Recover if review::interactive(body) => {
                        let detail = &review.as_ref().ok_or(STALE)?.detail;
                        let result = self
                            .recovery_decision(db, &binding, body, detail, &receipt)
                            .await?;
                        return Ok((current + 1, result));
                    }
                    Op::Migrate | Op::Recover => {
                        let tx = db.transaction()?;
                        let result = self.migrate(&tx, &binding, body, op)?;
                        receipt.commit(tx, &result)?;
                        return Ok((current + 1, result));
                    }
                    _ => {
                        self.local_action(db, source, op, &binding, body, review.as_ref())
                            .await?
                    }
                }
            }
        };
        let saved = if matches!(op, Op::Invite | Op::Export) {
            json!({"completed":true,"one_time_output":true})
        } else {
            result.clone()
        };
        let tx = db.transaction()?;
        receipt.commit(tx, &saved)?;
        Ok((current + 1, result))
    }

    async fn serve(
        &self,
        request: &RequestEnvelope,
        channel: ManagementSource,
    ) -> Result<(u64, Value)> {
        let source = ConfigurationSource::bind(self.config.clone()).await?;
        source.validate_private_path("sync data", &self.data)?;
        let source = match &self.embedded {
            Some(profile) => source.embedded_profile(profile.clone())?,
            None => source,
        };
        let mut db = self.open()?;
        // A committed workspace decision can precede YAML publication. Never
        // return its receipt or accept another action until recovery finishes.
        if db.table_exists(None, "workspace")?
            && db.query_row(
                "SELECT EXISTS(SELECT 1 FROM workspace WHERE previous IS NOT NULL)",
                [],
                |row| row.get::<_, bool>(0),
            )?
        {
            crate::workspace::Workspace::open(&mut db, &source, self.role, None)?
                .load()
                .await?;
        }
        self.recover_slots(&db)?;
        let result = self.execute(request, channel, &mut db, &source).await;
        self.recover_slots(&db)?;
        if result.is_ok()
            && matches!(
                Op::parse(&request.operation),
                Some(
                    Op::Review
                        | Op::Merge
                        | Op::Restore
                        | Op::Pull
                        | Op::Link
                        | Op::Localize
                        | Op::Detach
                )
            )
        {
            self.activation.send_replace(());
        }
        if result.is_ok()
            && matches!(
                Op::parse(&request.operation),
                Some(
                    Op::Configure
                        | Op::Trust
                        | Op::Join
                        | Op::Migrate
                        | Op::Recover
                        | Op::Detach
                        | Op::Fetch
                        | Op::Pull
                )
            )
        {
            self.bindings.send_replace(());
        }
        db.execute(
            "INSERT INTO sync_audit(actor,operation,outcome) VALUES(?,?,?)",
            params![
                identity(&request.actor.id, channel),
                request.operation,
                if result.is_ok() { "ok" } else { "rejected" }
            ],
        )?;
        result
    }
}

#[async_trait::async_trait]
impl SyncDispatcher for Controller {
    async fn dispatch_sync(
        &self,
        request: RequestEnvelope,
        channel: ManagementSource,
    ) -> ResponseEnvelope {
        let failure =
            |error| ResponseEnvelope::failure(request.request_id.clone(), scope(0), error);
        let Some(op) = Op::parse(&request.operation) else {
            return failure(ErrorBody {
                code: Code::UnsupportedOperation,
                message: "unknown synchronization operation".into(),
                details: None,
            });
        };
        if let Err(error) = op.authorize_from(&request, self.role(), channel) {
            return failure(error);
        }
        let controller = self.clone();
        let input = request.clone();
        let permit = self.gate.clone().lock_owned().await;
        // Keep rusqlite connections and non-Send workspace transactions
        // on one worker. Hold the gate through cleanup after a lost response.
        let result = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            tokio::runtime::Handle::current().block_on(controller.serve(&input, channel))
        })
        .await
        .unwrap_or(Err(STORE));
        match result {
            Ok((generation, value)) => {
                ResponseEnvelope::success(request.request_id, scope(generation), value)
            }
            Err(Failure(code, message, _)) => failure(ErrorBody {
                code,
                message: message.into(),
                details: None,
            }),
        }
    }
}

#[cfg(test)]
mod tests;
