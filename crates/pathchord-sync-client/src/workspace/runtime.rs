//! Only a previously opened, private role workspace can contribute to startup.
use super::*;
use rusqlite::{OpenFlags, OptionalExtension};

#[derive(Clone)]
pub struct RuntimeWorkspace {
    data: PathBuf,
    root: PathBuf,
    role: Role,
}

impl RuntimeWorkspace {
    pub fn new(data: PathBuf, root: PathBuf, role: Role) -> Self {
        Self { data, root, role }
    }

    fn existing(&self, write: bool) -> Result<Option<Connection>> {
        let path = self.data.join("workspace.sqlite");
        let meta = match std::fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(Error::Path),
            Ok(m) => m,
        };
        if !meta.is_file() || !std::fs::symlink_metadata(&self.data).is_ok_and(|m| m.is_dir()) {
            return Err(Error::Path);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(Error::Path);
            }
        }
        let access = if write {
            OpenFlags::SQLITE_OPEN_READ_WRITE
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY
        };
        // Android may alias the app-private parent in the application mount
        // namespace. Resolve only parents, never the sync directory or DB file.
        let parent = self
            .data
            .parent()
            .ok_or(Error::Path)?
            .canonicalize()
            .map_err(|_| Error::Path)?;
        let path = parent
            .join(self.data.file_name().ok_or(Error::Path)?)
            .join("workspace.sqlite");
        let db = Connection::open_with_flags(path, access | OpenFlags::SQLITE_OPEN_NOFOLLOW)?;
        if !db.table_exists(None, "workspace")? {
            return Ok(None);
        }
        let root = self.root.to_str().ok_or(Error::Path)?;
        if !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM workspace WHERE id=1 AND root=? AND role=?)",
            params![root, self.role.name()],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::Recovery);
        }
        Ok(Some(db))
    }

    /// Directory entries already appear in discovery. Never add them twice.
    pub fn managed(&self) -> Result<Vec<String>> {
        let Some(db) = self.existing(false)? else {
            return Ok(Vec::new());
        };
        let tx = db.unchecked_transaction()?;
        if tx.query_row("SELECT directory FROM workspace WHERE id=1", [], |r| {
            r.get::<_, bool>(0)
        })? {
            return Ok(Vec::new());
        }
        let state = snapshot(&tx)?;
        if state.previous.is_some() {
            return Err(Error::Recovery);
        }
        Ok(state.files.into_values().collect())
    }

    pub fn pending(&self) -> Result<Option<i64>> {
        let Some(db) = self.existing(false)? else {
            return Ok(None);
        };
        Ok(db.query_row("SELECT generation FROM workspace WHERE id=1 AND previous IS NULL AND active IS NOT generation",[],|r|r.get(0)).optional()?)
    }

    pub fn acknowledge(&self, generation: i64, outcome: Reload) -> Result<()> {
        let db = self.existing(true)?.ok_or(Error::Recovery)?;
        acknowledge(&db, generation, outcome)
    }
}

pub(super) fn acknowledge(db: &Connection, generation: i64, outcome: Reload) -> Result<()> {
    let sql = match outcome {
        Reload::Active => "UPDATE workspace SET active=generation,restart=NULL",
        Reload::NeedsRestart => "UPDATE workspace SET restart=generation",
    };
    if db.execute(
        &format!(
            "{sql} WHERE id=1 AND generation=? AND previous IS NULL AND active IS NOT generation"
        ),
        [generation],
    )? != 1
    {
        return Err(Error::Recovery);
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn private_parent_alias_does_not_permit_linked_workspace_files() {
        let root = tempfile::tempdir().unwrap();
        let state = root.path().join("state");
        let alias = root.path().join("alias");
        let data = state.join("sync");
        std::fs::create_dir_all(&data).unwrap();
        symlink(&state, &alias).unwrap();
        let file = data.join("workspace.sqlite");
        Connection::open(&file)
            .unwrap()
            .execute_batch("CREATE TABLE local_sync(n INTEGER)")
            .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let workspace =
            RuntimeWorkspace::new(alias.join("sync"), root.path().into(), Role::Ingress);
        assert!(workspace.managed().unwrap().is_empty());
        let other = state.join("other");
        std::fs::rename(&file, &other).unwrap();
        symlink(&other, &file).unwrap();
        assert!(workspace.managed().is_err());
        std::fs::remove_file(&file).unwrap();
        std::fs::rename(&other, &file).unwrap();
        let moved = state.join("moved");
        std::fs::rename(&data, &moved).unwrap();
        symlink(&moved, &data).unwrap();
        assert!(workspace.managed().is_err());
    }
}
