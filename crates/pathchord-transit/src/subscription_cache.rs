//! A short-lived undo record in the configured private cache bridges file
//! replacement and the owner's SQLite transaction. The ordinary on-disk format
//! before and after a refresh remains the normalized cache envelope.
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pathchord_policy::SubscriptionId;
use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

use super::{MAX_CACHE_BYTES, SubscriptionError, atomic_write};

const MAGIC: &[u8] = b"PathChord/cache-transaction/v1\0";
const ID_BYTES: usize = 16;
const OWNER_END: usize = MAGIC.len() + 32;
const ID_END: usize = OWNER_END + ID_BYTES;
const HEADER: usize = ID_END + 8;
const ABSENT: u64 = u64::MAX;

pub(super) struct PreparedCache {
    pub path: PathBuf,
    pub owner: SubscriptionId,
    pub id: u128,
    pub contents: Vec<u8>,
    pub final_file: atomic_write_file::AtomicWriteFile,
}

impl PreparedCache {
    pub async fn install(
        &self,
        prior_commit: Option<&str>,
        cache_paths: &BTreeMap<SubscriptionId, PathBuf>,
    ) -> Result<String, SubscriptionError> {
        let previous =
            match resolve_record(&self.path, &self.owner, prior_commit, Some(cache_paths)).await {
                Ok(previous) => previous,
                // A corrupt or oversized cache cannot supply a last-good snapshot.
                Err(SubscriptionError::InvalidCache) => None,
                Err(error) => return Err(error),
            };
        // An absolute path can still alias a relative name after resolution.
        // Protect a live owner's compacted file just as we protect its journal.
        #[derive(serde::Deserialize)]
        struct CacheOwner {
            subscription_id: SubscriptionId,
        }
        if let Some(contents) = &previous
            && let Ok(owner) = serde_json::from_slice::<CacheOwner>(contents)
            && owner.subscription_id != self.owner
            && let Some(current) = cache_paths.get(&owner.subscription_id)
            && same_cache_file(&self.path, current).await?
        {
            return Err(SubscriptionError::InvalidCachePath);
        }
        let mut record = Vec::with_capacity(
            HEADER + previous.as_ref().map_or(0, Vec::len) + self.contents.len(),
        );
        record.extend_from_slice(MAGIC);
        record.extend_from_slice(&Sha256::digest(self.owner.as_str().as_bytes()));
        record.extend_from_slice(&self.id.to_be_bytes());
        record.extend_from_slice(
            &previous
                .as_ref()
                .map_or(ABSENT, |data| data.len() as u64)
                .to_be_bytes(),
        );
        if let Some(data) = previous {
            record.extend_from_slice(&data);
        }
        record.extend_from_slice(&self.contents);
        atomic_write(&self.path, record).await?;
        Ok(format!("{:032x}", self.id))
    }
}

// The previous owner may have moved its cache to a new, not-yet-created
// file. Resolve existing parent-directory aliases before allowing replacement.
async fn same_cache_file(path: &Path, current: &Path) -> Result<bool, SubscriptionError> {
    if path == current {
        return Ok(true);
    }
    let current = match tokio::fs::canonicalize(current).await {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(SubscriptionError::CacheIo),
    };
    Ok(tokio::fs::canonicalize(path)
        .await
        .map_err(|_| SubscriptionError::CacheIo)?
        == current)
}

async fn read_file(path: &Path) -> Result<Option<Vec<u8>>, SubscriptionError> {
    let meta = match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_file() => meta,
        Ok(_) => return Err(SubscriptionError::CacheIo),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(SubscriptionError::CacheIo),
    };
    let maximum = 2 * MAX_CACHE_BYTES + HEADER as u64;
    if meta.len() > maximum {
        return Err(SubscriptionError::InvalidCache);
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| SubscriptionError::CacheIo)?;
    let mut contents = Vec::with_capacity(meta.len() as usize);
    file.take(maximum + 1)
        .read_to_end(&mut contents)
        .await
        .map_err(|_| SubscriptionError::CacheIo)?;
    if contents.len() as u64 > maximum {
        return Err(SubscriptionError::InvalidCache);
    }
    Ok(Some(contents))
}

// Select only the candidate whose transaction ID was recorded by the owner.
// Recovery can return an old compacted envelope. The subscriber still checks
// its embedded receipt before admitting it for the current subscription.
pub(super) async fn read_committed(
    path: &Path,
    owner: &SubscriptionId,
    committed: Option<&str>,
) -> Result<Option<Vec<u8>>, SubscriptionError> {
    resolve_record(path, owner, committed, None).await
}

async fn resolve_record(
    path: &Path,
    owner: &SubscriptionId,
    committed: Option<&str>,
    installing: Option<&BTreeMap<SubscriptionId, PathBuf>>,
) -> Result<Option<Vec<u8>>, SubscriptionError> {
    let Some(contents) = read_file(path).await? else {
        return Ok(None);
    };
    if !contents.starts_with(MAGIC) {
        if contents.len() as u64 > MAX_CACHE_BYTES {
            return Err(SubscriptionError::InvalidCache);
        }
        return Ok(Some(contents));
    }
    if contents.len() < HEADER {
        return Err(SubscriptionError::InvalidCache);
    }
    // Two configured sources can point at the same path. Only the owner of
    // an interrupted refresh has the receipt needed to compact its record.
    let previous_owner = &contents[MAGIC.len()..OWNER_END];
    if previous_owner != &Sha256::digest(owner.as_str().as_bytes())[..] {
        // Never recover or compact a foreign transaction. A fresh publication
        // may replace an abandoned journal only after its owner moved away.
        let Some(paths) = installing else {
            return Err(SubscriptionError::CacheIo);
        };
        for (id, current) in paths {
            if previous_owner == &Sha256::digest(id.as_str().as_bytes())[..]
                && same_cache_file(path, current).await?
            {
                return Err(SubscriptionError::InvalidCachePath);
            }
        }
        return Ok(None);
    }
    let id = u128::from_be_bytes(
        contents[OWNER_END..ID_END]
            .try_into()
            .expect("checked header"),
    );
    let previous = u64::from_be_bytes(contents[ID_END..HEADER].try_into().expect("checked header"));
    let prior_len = if previous == ABSENT { 0 } else { previous };
    if prior_len > MAX_CACHE_BYTES || prior_len > (contents.len() - HEADER) as u64 {
        return Err(SubscriptionError::InvalidCache);
    }
    let split = HEADER + prior_len as usize;
    if contents.len() == split || (contents.len() - split) as u64 > MAX_CACHE_BYTES {
        return Err(SubscriptionError::InvalidCache);
    }
    let selected = if committed == Some(format!("{id:032x}").as_str()) {
        Some(&contents[split..])
    } else if previous == ABSENT {
        None
    } else {
        Some(&contents[HEADER..split])
    };
    // The on-disk record remains recoverable with the same receipt if
    // compaction fails. Reading a selected cache does not depend on free space.
    match selected {
        Some(data) => {
            let _ = atomic_write(path, data.to_vec()).await;
        }
        None => {
            let _ = tokio::fs::remove_file(path).await;
        }
    }
    Ok(selected.map(<[u8]>::to_vec))
}
