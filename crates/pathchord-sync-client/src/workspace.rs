//! Host-local publication. Validation and activation are separate. A pending
//! directory generation must be recovered before using its ownership records.
use crate::ownership::{Catalog, Change, Key, Policy};
use pathchord_config::{
    ConfigurationDocuments, ConfigurationError, ConfigurationSource, MAX_CONFIGURATION_BYTES,
    MAX_CONFIGURATION_DEPTH, MAX_CONFIGURATION_FILES, Role, SourceTransaction, WorkspaceChange,
};
use pathchord_policy::{Generation, KubeConfig};
use rusqlite::{Connection, params};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Directory,
    Managed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Usage {
    pub files: usize,
    pub bytes: u64,
    pub depth: usize,
}
#[derive(Debug, Error)]
pub enum Error {
    #[error("source unavailable")]
    Source(#[from] ConfigurationError),
    #[error("sync ownership conflict")]
    Conflict(#[from] crate::ownership::Error),
    #[error("workspace unavailable")]
    Store(#[from] rusqlite::Error),
    #[error("unsafe or conflicting workspace path")]
    Path,
    #[error("workspace files were independently edited")]
    Edited,
    #[error("combined configuration failed validation")]
    Graph,
    #[error("workspace recovery required")]
    Recovery,
    #[error("configuration exceeds discovery limits: current {current:?}, projected {projected:?}")]
    Limits { current: Usage, projected: Usage },
}
type Result<T> = std::result::Result<T, Error>;
type Files = BTreeMap<PathBuf, String>;

fn segment(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 63
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !matches!(s, "con" | "prn" | "aux" | "nul")
        && !(s.len() == 4
            && (s.starts_with("com") || s.starts_with("lpt"))
            && s.as_bytes()[3].is_ascii_digit())
}
pub fn relative(key: &Key) -> Result<PathBuf> {
    let mut kind = String::new();
    let raw = key.kind.as_bytes();
    for (i, &b) in raw.iter().enumerate() {
        if b.is_ascii_uppercase()
            && i > 0
            && (raw[i - 1].is_ascii_lowercase()
                || raw.get(i + 1).is_some_and(u8::is_ascii_lowercase))
        {
            kind.push('-');
        }
        kind.push(b.to_ascii_lowercase() as char);
    }
    if !segment(&key.namespace) || !segment(&kind) || !segment(&key.name) {
        return Err(Error::Path);
    }
    Ok(Path::new("synced")
        .join(&key.namespace)
        .join(kind)
        .join(format!("{}.yaml", key.name)))
}

impl Usage {
    pub fn of<'a>(files: impl IntoIterator<Item = (&'a Path, u64)>) -> Self {
        let mut sizes = Self::default();
        for (path, size) in files {
            sizes.files = sizes.files.saturating_add(1);
            sizes.bytes = sizes.bytes.saturating_add(size);
            sizes.depth = sizes.depth.max(path.components().count().saturating_sub(1));
        }
        sizes
    }
    pub fn preflight(self, projected: Self) -> Result<()> {
        if projected.files > MAX_CONFIGURATION_FILES
            || projected.bytes > MAX_CONFIGURATION_BYTES
            || projected.depth > MAX_CONFIGURATION_DEPTH
        {
            return Err(Error::Limits {
                current: self,
                projected,
            });
        }
        Ok(())
    }
}
fn usage(files: &Files) -> Usage {
    Usage::of(files.iter().map(|(p, v)| (p.as_path(), v.len() as u64)))
}
fn read_files(source: &ConfigurationSource, docs: ConfigurationDocuments) -> Result<Files> {
    docs.files
        .into_iter()
        .zip(docs.documents)
        .map(|(path, data)| {
            let key = path
                .strip_prefix(source.base_directory())
                .map_err(|_| Error::Path)?;
            Ok((key.to_owned(), data))
        })
        .collect()
}

fn validate(role: Role, files: &Files) -> Result<()> {
    let docs = files.values().map(String::as_str);
    match role {
        Role::Ingress => {
            KubeConfig::from_documents(docs)
                .and_then(|g| g.into_validated_snapshot(Generation::new(1)))
                .map_err(|_| Error::Graph)?;
        }
        Role::Egress => {
            pathchord_config::parse_egress_service_documents(docs).map_err(|_| Error::Graph)?;
        }
    }
    Ok(())
}

pub struct Workspace<'a> {
    db: &'a mut Connection,
    source: &'a ConfigurationSource,
    mode: Mode,
    role: Role,
}
impl<'a> Workspace<'a> {
    /// The host opens its private SQLite file outside configuration discovery.
    /// Pin mode and source identity at first enrollment. Permission failures
    /// must not silently switch the materialization strategy.
    pub fn open(
        db: &'a mut Connection,
        source: &'a ConfigurationSource,
        role: Role,
        mode: Option<Mode>,
    ) -> Result<Self> {
        let root = source.path().to_str().ok_or(Error::Path)?;
        if let Some(path) = db.path().filter(|s| !s.is_empty()) {
            source.validate_private_path("sync database", Path::new(path))?;
        }
        if mode == Some(Mode::Directory) && !source.is_directory() {
            return Err(Error::Path);
        }
        crate::publication::initialize(db).map_err(|_| Error::Recovery)?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS workspace(
      id INTEGER PRIMARY KEY CHECK(id=1),root TEXT NOT NULL,role TEXT NOT NULL,
      directory INTEGER NOT NULL, generation INTEGER NOT NULL, files BLOB NOT NULL, previous BLOB, active INTEGER, restart INTEGER)",
        )?;
        let default = source.is_directory()
            && !cfg!(target_os = "android")
            && std::fs::metadata(root).is_ok_and(|m| !m.permissions().readonly());
        db.execute(
            "INSERT OR IGNORE INTO workspace VALUES(1,?,?,?,0,X'7b7d',NULL,NULL,NULL)",
            params![
                root,
                role.name(),
                mode.map_or(default, |m| m == Mode::Directory)
            ],
        )?;
        let directory: bool = db.query_row(
            "SELECT directory FROM workspace WHERE id=1 AND root=? AND role=?",
            params![root, role.name()],
            |r| r.get(0),
        )?;
        let pinned = if directory {
            Mode::Directory
        } else {
            Mode::Managed
        };
        if (directory && !source.is_directory()) || mode.is_some_and(|m| m != pinned) {
            return Err(Error::Path);
        }
        Ok(Self {
            db,
            source,
            mode: pinned,
            role,
        })
    }
    /// Record only the host's explicit outcome for this generation. A
    /// restart-only change never advances the active generation.
    pub fn acknowledge(&self, generation: i64, outcome: Reload) -> Result<()> {
        let sql = match outcome {
            Reload::Active => "UPDATE workspace SET active=generation,restart=NULL",
            Reload::NeedsRestart => "UPDATE workspace SET restart=generation",
        };
        if self.db.execute(&format!("{sql} WHERE id=1 AND generation=? AND previous IS NULL AND active IS NOT generation"),[generation])?!=1{
            return Err(Error::Recovery)
        }
        Ok(())
    }
    pub fn generations(&self) -> Result<Generations> {
        Ok(self.db.query_row(
            "SELECT generation,active,restart,previous IS NOT NULL FROM workspace WHERE id=1",
            [],
            |r| {
                Ok(Generations {
                    persisted: r.get(0)?,
                    active: r.get(1)?,
                    pending_restart: r.get(2)?,
                    recovering: r.get(3)?,
                })
            },
        )?)
    }
    /// Preserve already materialized private references during ownership-only
    /// changes. Never use this copy to project a changed definition.
    pub(crate) fn bound_resources(&self) -> Result<BTreeMap<Key, Value>> {
        let state = snapshot(self.db)?;
        let mut bound = BTreeMap::new();
        for (key, entry) in Catalog::load(self.db)?.materialized() {
            if entry.definition.binding().is_some() {
                let yaml = state.files.get(&relative(key)?).ok_or(Error::Recovery)?;
                bound.insert(
                    key.clone(),
                    serde_yaml::from_str(yaml).map_err(|_| Error::Recovery)?,
                );
            }
        }
        Ok(bound)
    }

    /// Return only declarations that are absent from normal file discovery.
    pub fn managed_documents(&self) -> Result<Vec<String>> {
        let state = snapshot(self.db)?;
        if state.previous.is_some() {
            return Err(Error::Recovery);
        }
        Ok(if self.mode == Mode::Managed {
            state.files.into_values().collect()
        } else {
            vec![]
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }
}

struct Snapshot {
    generation: i64,
    files: Files,
    previous: Option<Files>,
    adoption: Option<[WorkspaceChange; 2]>,
}
fn snapshot(db: &Connection) -> Result<Snapshot> {
    let (generation, files, previous): (i64, Vec<u8>, Option<Vec<u8>>) = db.query_row(
        "SELECT generation,files,previous FROM workspace WHERE id=1",
        [],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let parse = |data: Vec<u8>| -> Result<Files> {
        let files: Files = serde_json::from_slice(&data).map_err(|_| Error::Recovery)?;
        for (p, doc) in &files {
            let value: Value = serde_yaml::from_str(doc).map_err(|_| Error::Recovery)?;
            if relative(&Key::from_resource(&value)?)? != *p {
                return Err(Error::Recovery);
            }
        }
        Ok(files)
    };
    // Legacy recovery stores a map of generated files. A localized adoption
    // instead journals the exact managed addition and generated removal.
    let files = parse(files)?;
    let (previous, adoption) = match previous {
        Some(bytes) if bytes.first() == Some(&b'[') => {
            let changes = serde_json::from_slice(&bytes).map_err(|_| Error::Recovery)?;
            (Some(files.clone()), Some(changes))
        }
        other => (other.map(parse).transpose()?, None),
    };
    Ok(Snapshot {
        generation,
        files,
        previous,
        adoption,
    })
}
fn combine(
    role: Role,
    mode: Mode,
    live: &Files,
    before: &Files,
    after: &Files,
) -> Result<(Files, Vec<WorkspaceChange>)> {
    let mut candidate = live.clone();
    let mut changes = Vec::new();
    let paths = before
        .keys()
        .chain(after.keys())
        .collect::<std::collections::BTreeSet<_>>();
    for path in paths {
        let old = before.get(path);
        let new = after.get(path);
        let current = live.get(path);
        if mode == Mode::Directory {
            if old != current {
                // A valid external edit remains the active declaration.
                // Only a write touching this file must await reconciliation.
                if old == new
                    && let Some(yaml) = current
                    && let Ok(doc) = serde_yaml::from_str::<Value>(yaml)
                    && relative(&Key::from_resource(&doc).map_err(|_| Error::Edited)?)? == *path
                {
                    continue;
                }
                return Err(Error::Edited);
            }
            if old != new {
                changes.push(WorkspaceChange {
                    path: path.to_owned(),
                    before: old.cloned(),
                    after: new.cloned(),
                });
            }
            candidate.remove(path);
        }
        if let Some(content) = new
            && candidate.insert(path.clone(), content.clone()).is_some()
        {
            return Err(Error::Path);
        }
    }
    usage(live).preflight(usage(&candidate))?;
    validate(role, &candidate)?;
    Ok((candidate, changes))
}

fn publish_files(
    root: &Path,
    guard: &SourceTransaction,
    changes: &[WorkspaceChange],
) -> Result<()> {
    if changes.is_empty() {
        return Ok(());
    }
    for change in changes {
        let mut parent = root.to_owned();
        for component in change.path.parent().ok_or(Error::Path)?.components() {
            let std::path::Component::Normal(segment) = component else {
                return Err(Error::Path);
            };
            parent.push(segment);
            match std::fs::create_dir(&parent) {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                _ => return Err(Error::Path),
            }
            if !std::fs::symlink_metadata(&parent).is_ok_and(|m| m.is_dir()) {
                return Err(Error::Path);
            }
        }
    }
    guard.commit_workspace(changes)?;
    Ok(())
}

pub enum Reload {
    Active,
    NeedsRestart,
}

pub struct Generations {
    pub persisted: i64,
    pub active: Option<i64>,
    pub pending_restart: Option<i64>,
    pub recovering: bool,
}

pub struct Validated {
    pub generation: i64,
    pub documents: Vec<String>,
}
impl Workspace<'_> {
    async fn lock(&self) -> Result<Option<SourceTransaction>> {
        if self.mode == Mode::Managed {
            return Ok(None);
        }
        Ok(Some(
            SourceTransaction::begin(self.source.path().to_owned()).await?,
        ))
    }
    async fn live(
        source: &ConfigurationSource,
        guard: &Option<SourceTransaction>,
    ) -> Result<Files> {
        let docs = if guard.is_some() {
            source.load_unlocked().await
        } else {
            source.load().await
        };
        match docs {
            Ok(docs) => read_files(source, docs),
            Err(ConfigurationError::EmptyDirectory) => Ok(Files::new()),
            Err(e) => Err(e.into()),
        }
    }
    fn finish(&self, generation: i64) -> Result<()> {
        let updated=self.db.execute(
            "UPDATE workspace SET previous=NULL WHERE id=1 AND generation=? AND previous IS NOT NULL",
            [generation],
        )?;
        if updated != 1 {
            return Err(Error::Recovery);
        }
        Ok(())
    }

    /// Complete an interrupted write before accepting further changes. The
    /// source lock first rolls back any partially materialized file set. Never
    /// overwrite a third state introduced by an external editor.
    pub async fn load(&self) -> Result<Validated> {
        let guard = self.lock().await?;
        let live = Self::live(self.source, &guard).await?;
        let state = snapshot(self.db)?;
        if let Some(changes) = state.adoption {
            let (candidate, published) = self.adoption_candidate(live, &changes)?;
            if !published {
                guard
                    .as_ref()
                    .ok_or(Error::Recovery)?
                    .commit_localized_adoption(&changes)?;
            }
            self.finish(state.generation)?;
            return Ok(Validated {
                generation: state.generation,
                documents: candidate.into_values().collect(),
            });
        }
        let already = state.files.iter().all(|(p, v)| live.get(p) == Some(v))
            && state.previous.as_ref().is_none_or(|prev| {
                prev.keys()
                    .all(|p| state.files.contains_key(p) || !live.contains_key(p))
            });
        let old = if already {
            &state.files
        } else {
            state.previous.as_ref().unwrap_or(&state.files)
        };
        let (combined, changes) = combine(self.role, self.mode, &live, old, &state.files)?;
        if state.previous.is_some() {
            publish_files(
                self.source.path(),
                guard.as_ref().ok_or(Error::Recovery)?,
                &changes,
            )?;
            self.finish(state.generation)?;
        }
        Ok(Validated {
            generation: state.generation,
            documents: combined.into_values().collect(),
        })
    }

    fn adoption_candidate(
        &self,
        mut live: Files,
        changes: &[WorkspaceChange; 2],
    ) -> Result<(Files, bool)> {
        let done = changes
            .iter()
            .all(|c| live.get(&c.path) == c.after.as_ref());
        if !done {
            if changes
                .iter()
                .any(|c| live.get(&c.path) != c.before.as_ref())
            {
                return Err(Error::Edited);
            }
            let before = usage(&live);
            let [managed, localized] = changes;
            live.remove(&localized.path);
            live.insert(
                managed.path.clone(),
                managed.after.clone().ok_or(Error::Path)?,
            );
            before.preflight(usage(&live))?;
        }
        validate(self.role, &live)?;
        Ok((live, done))
    }

    /// Transfer a localized directory declaration to managed.yaml. The
    /// database journal survives a crash on either side of the file rename.
    pub async fn adopt_localized(
        &mut self,
        expected: i64,
        key: &Key,
        documents: &ConfigurationDocuments,
        managed: &pathchord_config::ResourceChange,
    ) -> Result<()> {
        if self.mode != Mode::Directory || managed.path != Path::new("managed.yaml") {
            return Err(Error::Path);
        }
        let guard = self.lock().await?;
        let live = Self::live(self.source, &guard).await?;
        if documents.files.len() != live.len()
            || documents
                .files
                .iter()
                .zip(&documents.documents)
                .any(|(path, text)| {
                    path.strip_prefix(self.source.base_directory())
                        .ok()
                        .and_then(|p| live.get(p))
                        != Some(text)
                })
        {
            return Err(Error::Edited);
        }
        let mut state = snapshot(self.db)?;
        if state.previous.is_some() || state.generation != expected {
            return Err(Error::Recovery);
        }
        let path = relative(key)?;
        let original = state.files.remove(&path).ok_or(Error::Path)?;
        let parse = |s: &str| pathchord_policy::resource_objects(s).map_err(|_| Error::Graph);
        let mut resources = parse(managed.before.as_deref().unwrap_or_default())?;
        resources.extend(parse(&original)?);
        if resources != parse(&managed.after)? {
            return Err(Error::Edited);
        }
        let changes = [
            WorkspaceChange {
                path: managed.path.clone(),
                before: managed.before.clone(),
                after: Some(managed.after.clone()),
            },
            WorkspaceChange {
                path,
                before: Some(original),
                after: None,
            },
        ];
        self.adoption_candidate(live, &changes)?;
        let generation = expected.checked_add(1).ok_or(Error::Recovery)?;
        let tx = self.db.transaction()?;
        Catalog::apply_in(
            &tx,
            &[Change::AdoptLocalized(key.clone())],
            &Policy::default(),
            |_| true,
        )?;
        let journal = serde_json::to_vec(&changes).map_err(|_| Error::Recovery)?;
        let files = serde_json::to_vec(&state.files).map_err(|_| Error::Recovery)?;
        if tx.execute(
            "UPDATE workspace SET generation=?,restart=NULL,previous=?,files=?
             WHERE id=1 AND generation=? AND previous IS NULL",
            params![generation, journal, files, expected],
        )? != 1
        {
            return Err(Error::Recovery);
        }
        tx.commit()?;
        guard
            .as_ref()
            .ok_or(Error::Recovery)?
            .commit_localized_adoption(&changes)?;
        self.finish(generation)
    }

    /// Render the host's approved, locally bound declarations, including any
    /// required private references. No approval can be inferred from YAML.
    pub async fn apply(
        &mut self,
        expected: i64,
        operations: &[Change],
        policy: &Policy,
        render: impl FnMut(&Key, &crate::ownership::Entry) -> Option<Value>,
    ) -> Result<Validated> {
        self.apply_fenced(
            expected,
            operations,
            policy,
            render,
            |_| true,
            |_, _| Ok(true),
        )
        .await
    }
    /// Edit a database declaration without creating a publication. A dry run
    /// exercises the same graph validation and rolls back before writing YAML.
    pub async fn edit_resource(
        &mut self,
        expected: i64,
        key: &Key,
        replacement: Option<Value>,
        dry_run: bool,
    ) -> Result<Validated> {
        use crate::ownership::{Carrier, Definition};
        let state = snapshot(self.db)?;
        let catalog = Catalog::load(self.db)?;
        let entry = catalog.entry(key).ok_or(Error::Path)?;
        if !matches!(entry.carrier, Carrier::Localized | Carrier::Synced) {
            return Err(Error::Path);
        }
        let change = if let Some(resource) = replacement {
            let content = serde_json::json!({"resource":resource});
            if entry.definition.binding().is_some()
                || !crate::projection::plain_update(self.role, &content)
            {
                return Err(Error::Graph);
            }
            Change::Edit {
                key: key.clone(),
                definition: Definition::projected(&content, None)?,
            }
        } else if entry.carrier == Carrier::Synced {
            Change::StageDeletion(key.clone())
        } else {
            Change::DeleteLocal(key.clone())
        };
        self.apply_fenced(
            expected,
            &[change],
            &Policy::default(),
            |other, entry| {
                if other == key {
                    Some(entry.definition.resource().clone())
                } else {
                    // Keep local references in unrelated declarations intact.
                    serde_yaml::from_str(state.files.get(&relative(other).ok()?)?).ok()
                }
            },
            |_| true,
            |_, _| Ok(!dry_run),
        )
        .await
    }

    pub(crate) async fn apply_fenced(
        &mut self,
        expected: i64,
        operations: &[Change],
        policy: &Policy,
        mut render: impl FnMut(&Key, &crate::ownership::Entry) -> Option<Value>,
        check: impl Fn(&Files) -> bool,
        record: impl FnOnce(&rusqlite::Transaction<'_>, i64) -> Result<bool>,
    ) -> Result<Validated> {
        let guard = self.lock().await?;
        let live = Self::live(self.source, &guard).await?;
        let state = snapshot(self.db)?;
        if state.previous.is_some() || state.generation != expected {
            return Err(Error::Recovery);
        }
        if !check(&live) {
            return Err(Error::Edited);
        }
        let generation = expected.checked_add(1).ok_or(Error::Recovery)?;
        let tx = self.db.transaction()?;
        let catalog = Catalog::apply_in(&tx, operations, policy, |_| true)?;
        crate::outbox::hold_unlinked(&tx, &catalog).map_err(|_| Error::Recovery)?;
        let mut next = Files::new();
        for (key, entry) in catalog.materialized() {
            let value = render(key, entry).ok_or(Error::Graph)?;
            if &Key::from_resource(&value)? != key {
                return Err(Error::Path);
            }
            let yaml = serde_yaml::to_string(&value).map_err(|_| Error::Graph)?;
            let path = relative(key)?;
            if !entry.dirty
                && entry.carrier == crate::ownership::Carrier::Synced
                && state.files.get(&path) != Some(&yaml)
            {
                crate::publication::record_export(&tx, key, &yaml).map_err(|_| Error::Graph)?;
            }
            if next.insert(path, yaml).is_some() {
                return Err(Error::Path);
            }
        }
        let (combined, changes) = combine(self.role, self.mode, &live, &state.files, &next)?;
        if Self::live(self.source, &guard).await? != live || !check(&live) {
            return Err(Error::Edited);
        }
        let bytes = serde_json::to_vec(&next).map_err(|_| Error::Graph)?;
        let updated = tx.execute(
            "UPDATE workspace SET generation=?,restart=NULL,previous=CASE WHEN ? THEN files END, files=?
             WHERE id=1 AND generation=? AND previous IS NULL",
            params![generation, !changes.is_empty(), bytes, expected],
        )?;
        if updated != 1 {
            return Err(Error::Recovery);
        }
        if !record(&tx, generation)? {
            tx.rollback()?;
            return Ok(Validated {
                generation: expected,
                documents: combined.into_values().collect(),
            });
        }
        tx.commit()?;
        if !changes.is_empty() {
            publish_files(
                self.source.path(),
                guard.as_ref().ok_or(Error::Recovery)?,
                &changes,
            )?;
            self.finish(generation)?;
        }
        Ok(Validated {
            generation,
            documents: combined.into_values().collect(),
        })
    }
}

impl Workspace<'_> {
    /// Incorporate external edits to *localized* declarations in place. The
    /// caller projects private bindings locally. No remote grant, queue write,
    /// signature or filesystem replacement is part of this transaction.
    pub async fn ingest_localized(
        &mut self,
        expected: i64,
        mut project: impl FnMut(
            &Value,
            &crate::ownership::Entry,
        ) -> Option<crate::ownership::Definition>,
    ) -> Result<i64> {
        if self.mode != Mode::Directory {
            return Err(Error::Path);
        }
        let guard = self.lock().await?;
        let live = Self::live(self.source, &guard).await?;
        let mut state = snapshot(self.db)?;
        if state.previous.is_some() || state.generation != expected {
            return Err(Error::Recovery);
        }
        validate(self.role, &live)?;
        let tx = self.db.transaction()?;
        let catalog = Catalog::load(&tx)?;
        let mut changes = vec![];
        for (key, entry) in catalog.materialized() {
            if entry.carrier != crate::ownership::Carrier::Localized {
                continue;
            }
            let path = relative(key)?;
            let content = live.get(&path).ok_or(Error::Edited)?;
            let saved = state.files.get_mut(&path).ok_or(Error::Recovery)?;
            if saved == content {
                continue;
            }
            let value: Value = serde_yaml::from_str(content).map_err(|_| Error::Graph)?;
            if Key::from_resource(&value)? != *key {
                return Err(Error::Edited);
            }
            let definition = project(&value, entry).ok_or(Error::Graph)?;
            changes.push(Change::Edit {
                key: key.clone(),
                definition,
            });
            saved.clone_from(content);
        }
        if changes.is_empty() {
            return Ok(expected);
        }
        Catalog::apply_in(&tx, &changes, &Policy::default(), |_| true)?;
        if Self::live(self.source, &guard).await? != live {
            return Err(Error::Edited);
        }
        let bytes = serde_json::to_vec(&state.files).map_err(|_| Error::Recovery)?;
        let generation = expected.checked_add(1).ok_or(Error::Recovery)?;
        let updated=tx.execute("UPDATE workspace SET generation=?,files=?,restart=NULL WHERE generation=? AND id=1 AND previous IS NULL",
            params![generation,bytes,expected])?;
        if updated != 1 {
            return Err(Error::Recovery);
        }
        tx.commit()?;
        Ok(generation)
    }
}

impl Workspace<'_> {
    /// Apply a manually reviewed pending update at the working copy only.
    /// Require an exact per-resource formal base. A pending parent, rename,
    /// missing binding or dirty edit requires explicit reconciliation first.
    pub async fn apply_proposal(
        &mut self,
        expected: i64,
        commit: &Value,
        approved: [u8; 32],
        render: impl FnMut(&Key, &crate::ownership::Entry) -> Option<Value>,
    ) -> Result<Validated> {
        use crate::ownership::{Carrier, Definition, Pair, Status};
        use pathchord_sync_protocol::{jcs::canonicalize, merkle::commit_statement};
        use sha2::{Digest, Sha256};
        let statement = commit_statement(commit).ok_or(Error::Graph)?;
        if Sha256::digest(canonicalize(&statement).map_err(|_| Error::Graph)?).as_slice()
            != approved
            || !commit["signatures"].as_array().is_some_and(Vec::is_empty)
            || statement["count"] == 0
        {
            return Err(Error::Graph);
        }
        let namespace_id = commit["namespaceId"].as_str().ok_or(Error::Graph)?;
        let catalog = Catalog::load(self.db)?;
        let mut edits = vec![];
        let mut seen = std::collections::BTreeSet::new();
        for change in commit["changes"].as_array().ok_or(Error::Graph)? {
            let pair = Pair {
                namespace_id: namespace_id.into(),
                resource_id: change["resourceId"].as_str().ok_or(Error::Graph)?.into(),
            };
            let assoc = catalog.association(&pair).ok_or(Error::Edited)?;
            let version = assoc.version.as_ref().ok_or(Error::Edited)?;
            let entry = catalog.entry(&assoc.key).ok_or(Error::Edited)?;
            if assoc.status != Status::Active
                || entry.carrier != Carrier::Synced
                || entry.dirty
                || version.epoch != commit["epoch"]
                || version.revision != change["base"]["revision"]
                || change["operation"] != "update"
                || !seen.insert(assoc.key.clone())
                || entry.definition.binding().is_some()
            {
                return Err(Error::Edited);
            }
            if !crate::projection::plain_update(self.role, &change["content"]) {
                return Err(Error::Graph);
            }
            let definition = Definition::projected(&change["content"], None)?;
            if definition.key()? != assoc.key || Key::from_resource(change)? != assoc.key {
                return Err(Error::Graph);
            }
            edits.push(Change::Edit {
                key: assoc.key.clone(),
                definition,
            });
        }
        self.apply(expected, &edits, &Policy::default(), render)
            .await
    }
}
