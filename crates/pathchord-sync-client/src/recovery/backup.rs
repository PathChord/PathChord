//! Device-private crash recovery. These database images may contain local
//! secrets. They have no portable export path. The host locks the owners at
//! one recovery boundary and stores the returned seal independently.
use super::{Error, Result, atomic, capture_pending, hash, present};
use crate::{outbox::Outbox, ownership::Catalog};
use pathchord_sync_protocol::recovery::TrustStore;
use rusqlite::{
    Connection, OpenFlags,
    backup::{Backup, StepResult},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    pub generation: u64,
    pub digest: [u8; 32],
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    generation: u64,
    workspace: [u8; 32],
    trust: [u8; 32],
    grants: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stores {
    pub workspace: PathBuf,
    pub trust: PathBuf,
    pub grants: PathBuf,
}
impl Stores {
    pub fn under(dir: &Path) -> Self {
        Self {
            workspace: dir.join("workspace.sqlite"),
            trust: dir.join("trust.sqlite"),
            grants: dir.join("grants.sqlite"),
        }
    }
    fn files(&self) -> [&Path; 3] {
        [&self.workspace, &self.trust, &self.grants]
    }
}

fn create(dir: &Path) -> Result<Stores> {
    let mut builder = DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    // A stale backup or a damaged active store must never be overwritten.
    builder.create(dir)?;
    Ok(Stores::under(dir))
}
fn new_file(path: &Path) -> Result<File> {
    let mut open = OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.mode(0o600);
    }
    Ok(open.open(path)?)
}
fn readonly(path: &Path) -> Result<Connection> {
    let db = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON")?;
    let clean: String = db.query_row("PRAGMA quick_check", [], |r| r.get(0))?;
    if clean != "ok" {
        return Err(Error::Recovery);
    }
    Ok(db)
}
fn version(db: &Connection) -> Result<i64> {
    Ok(db.query_row("PRAGMA data_version", [], |r| r.get(0))?)
}
fn copy(source: &Connection, to: &Path) -> Result<()> {
    new_file(to)?;
    let mut output = Connection::open_with_flags(
        to,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    {
        let backup = Backup::new(source, &mut output)?;
        loop {
            match backup.step(256)? {
                StepResult::More => continue,
                StepResult::Done => break,
                _ => return Err(Error::Recovery),
            }
        }
    }
    // Ensure every committed page is in this file before computing its digest.
    output.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode=DELETE;")?;
    output.close().map_err(|_| Error::Recovery)?;
    File::open(to)?.sync_all()?;
    Ok(())
}

fn digest(path: &Path) -> Result<[u8; 32]> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(Error::Recovery);
    }
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = [0; 16 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn validate_workspace(db: &Connection) -> Result<()> {
    if !present(db, "sync_destinations")? || !present(db, "sync_ownership")? {
        return Err(Error::Recovery);
    }
    Catalog::load(db).map_err(|_| Error::Recovery)?;
    if present(db, "workspace")?
        && db.query_row(
            "SELECT previous IS NOT NULL FROM workspace WHERE id=1",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Err(Error::Recovery);
    }
    if present(db, "sync_outbox")? {
        let mut stmt = db.prepare("SELECT namespace,epoch FROM sync_outbox")?;
        for row in stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (ns, epoch) = row?;
            Outbox::open(db, &ns, &epoch).map_err(|_| Error::Recovery)?;
        }
    }
    Ok(())
}

pub fn capture(owners: &Stores, directory: &Path, generation: u64) -> Result<Seal> {
    if generation == 0 {
        return Err(Error::Recovery);
    }
    let images = create(directory)?;
    let sources = owners
        .files()
        .map(readonly)
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let before = sources.iter().map(version).collect::<Result<Vec<_>>>()?;
    if !present(&sources[1], "anchor")?
        || !present(&sources[1], "history")?
        || !(present(&sources[2], "authorization_metadata")? || present(&sources[2], "trust")?)
    {
        return Err(Error::Recovery);
    }
    validate_workspace(&sources[0])?;
    for (db, output) in sources.iter().zip(images.files()) {
        copy(db, output)?;
    }
    if sources.iter().map(version).collect::<Result<Vec<_>>>()? != before {
        return Err(Error::Recovery);
    }
    let manifest = Manifest {
        generation,
        workspace: digest(&images.workspace)?,
        trust: digest(&images.trust)?,
        grants: digest(&images.grants)?,
    };
    let bytes = serde_json::to_vec(&manifest).map_err(|_| Error::Recovery)?;
    let mut file = new_file(&directory.join("seal.json"))?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    #[cfg(unix)]
    File::open(directory)?.sync_all()?;
    Ok(Seal {
        generation,
        digest: hash(&bytes),
    })
}

fn manifest(directory: &Path, seal: &Seal) -> Result<Manifest> {
    let file = directory.join("seal.json");
    let meta = fs::symlink_metadata(&file)?;
    if !meta.is_file() || meta.len() > 4096 {
        return Err(Error::Recovery);
    }
    let bytes = fs::read(file)?;
    let saved: Manifest = serde_json::from_slice(&bytes).map_err(|_| Error::Recovery)?;
    if saved.generation != seal.generation || hash(&bytes) != seal.digest {
        return Err(Error::Recovery);
    }
    Ok(saved)
}

/// A stale or unverifiable workspace never authorizes an association or
/// replay. Keep its original files for manual salvage, including WAL data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Condition {
    Intact,
    Damaged,
    Changed,
}
pub fn inspect(path: &Path, expected: [u8; 32]) -> Condition {
    match readonly(path).and_then(|db| {
        validate_workspace(&db)?;
        digest(path)
    }) {
        Ok(found) if found == expected => Condition::Intact,
        Ok(_) => Condition::Changed,
        Err(_) => Condition::Damaged,
    }
}

/// Copy sealed images into a new private recovery directory. Never replace
/// the live files. The host still checks grant provenance, current floors,
/// credential availability and the full graph before offering a cutover.
pub fn stage(
    directory: &Path,
    seal: &Seal,
    target: &Path,
    binding: &str,
    namespace: &str,
) -> Result<Stores> {
    let saved = manifest(directory, seal)?;
    let images = Stores::under(directory);
    let staged = create(target)?;
    for ((input, output), expected) in images.files().into_iter().zip(staged.files()).zip([
        saved.workspace,
        saved.trust,
        saved.grants,
    ]) {
        if !fs::symlink_metadata(input)?.is_file() {
            return Err(Error::Recovery);
        }
        let mut file = new_file(output)?;
        std::io::copy(&mut File::open(input)?, &mut file)?;
        file.sync_all()?;
        // Validate copies before opening them. Never consume side files
        // placed alongside a previously sealed image.
        if digest(output)? != expected {
            return Err(Error::Recovery);
        }
        readonly(output)?;
    }
    let trust = TrustStore::open(&staged.trust, binding, namespace).map_err(|_| Error::Recovery)?;
    let db = Connection::open_with_flags(
        &staged.workspace,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NOFOLLOW,
    )?;
    validate_workspace(&db)?;
    atomic(&db, || {
        let destinations = db
            .prepare("SELECT ns,epoch FROM sync_destinations")?
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        if !destinations
            .iter()
            .any(|(ns, epoch)| ns == namespace && epoch == trust.trust().epoch())
        {
            return Err(Error::Recovery);
        }
        for (ns, epoch) in destinations {
            capture_pending(&db, &ns, &epoch)?;
        }
        db.execute("UPDATE sync_destinations SET state='recovery',consent=NULL,generation=generation+1 WHERE state!='frozen'",[])?;
        Ok(())
    })?;
    Ok(staged)
}

/// Compare a staged copy against an independent live trust floor without
/// modifying either. This check does not authorize a cutover or release work.
#[derive(Debug, PartialEq, Eq)]
pub struct Review {
    pub missing_bindings: usize,
    pub uncertain_deliveries: usize,
    pub pending_deliveries: usize,
}

pub fn review(
    staged: &Stores,
    binding: &str,
    independent: &TrustStore,
    mut available: impl FnMut(&crate::ownership::Key, [u8; 32]) -> bool,
) -> Result<Review> {
    let ns = independent.trust().namespace_id();
    let saved = TrustStore::open(&staged.trust, binding, ns).map_err(|_| Error::Recovery)?;
    if !independent
        .matches_backup(&saved)
        .map_err(|_| Error::Recovery)?
    {
        return Err(Error::History);
    }
    let db = readonly(&staged.workspace)?;
    validate_workspace(&db)?;
    let catalog = Catalog::load(&db).map_err(|_| Error::Recovery)?;
    let mut report = Review {
        missing_bindings: 0,
        uncertain_deliveries: 0,
        pending_deliveries: 0,
    };
    for (key, entry) in catalog.declarations() {
        if let Some(private) = entry.definition.binding()
            && !available(key, private)
        {
            report.missing_bindings += 1;
        }
    }
    let has_outbox = present(&db, "sync_outbox")?;
    let mut destinations = db.prepare("SELECT ns,epoch,state FROM sync_destinations")?;
    let rows = destinations.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (source, epoch, state) = row?;
        if !matches!(state.as_str(), "recovery" | "frozen") {
            return Err(Error::Review);
        }
        if has_outbox {
            let queue = Outbox::open(&db, &source, &epoch).map_err(|_| Error::Recovery)?;
            for id in queue.queue().ids() {
                if queue.lookup(id).is_some() {
                    report.uncertain_deliveries += 1;
                } else if !matches!(
                    queue.queue().status(id),
                    Some(
                        pathchord_sync_protocol::offline::Status::Published
                            | pathchord_sync_protocol::offline::Status::Cancelled
                    )
                ) {
                    report.pending_deliveries += 1;
                }
            }
        }
    }
    Ok(report)
}
